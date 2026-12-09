//! An AArch64 simulator of the subset the translator emits, written from
//! the Arm ARM's pseudocode (DDI 0487: AddWithCarry, DecodeBitMasks,
//! ShiftReg, ConditionHolds, each instruction's Operation): it runs a
//! block's words on a register file and a memory, until an `svc` or a
//! fault. Independent of the encoder: it decodes the words itself, so an
//! encoder field set wrong gives another instruction here and the
//! differential tests catch it. An instruction outside the subset stops
//! it (`Stop::Undefined`), which the tests treat as a failure.
//!
//! Ordered accesses (LDAR/LDAPR/STLR) and the atomics (FEAT_LSE: the
//! LD<op>, SWP, CAS and CASP forms) to an unaligned address fault for
//! alignment, as without FEAT_LSE2: the strictest processor, so the
//! fault path to the interpreter is exercised.

#![allow(dead_code)]

pub mod fp;

/// Why a memory access failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemErr {
    /// No page there (a translation fault).
    NotPresent,
    /// The page does not allow it (a permission fault).
    Denied,
}

pub trait SimMem {
    fn load(&mut self, addr: u64, size: usize) -> Result<u64, MemErr>;
    fn store(&mut self, addr: u64, size: usize, value: u64) -> Result<(), MemErr>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Svc(u16),
    /// A data abort: `pc` the faulting instruction.
    Fault {
        pc: u64,
        addr: u64,
        write: bool,
        present: bool,
    },
    /// An alignment fault of an ordered access.
    Align {
        pc: u64,
        addr: u64,
        write: bool,
    },
    /// A word outside the subset (or outside the code).
    Undefined {
        pc: u64,
        word: u32,
    },
    /// The step limit.
    Limit,
}

#[derive(Clone, Debug, Default)]
pub struct Sim {
    /// X0-X30.
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    /// PSTATE.NZCV in bits 31:28.
    pub nzcv: u64,
    pub retired: u64,
    /// RETs run (the return-address stack's predictions taken).
    pub rets: u64,
    /// V0-V31 (128 bits each).
    pub v: [u128; 32],
    /// FPCR and FPSR (`fp`).
    pub fpcr: u64,
    pub fpsr: u64,
    /// Ordered accesses and atomics may be unaligned (no alignment
    /// fault): a processor unlike the Arm ARM's, which the 4 GiB test's
    /// mutation runs on (`diff.rs`, `accesses_across_4_gib`).
    pub align_lax: bool,
}

fn bits(w: u32, hi: u32, lo: u32) -> u32 {
    (w >> lo) & ((1u32 << (hi - lo + 1)) - 1)
}

fn ones(n: u32) -> u64 {
    if n >= 64 { u64::MAX } else { (1u64 << n) - 1 }
}

fn ror(v: u64, r: u32, esize: u32) -> u64 {
    let m = ones(esize);
    let v = v & m;
    let r = r % esize;
    if r == 0 { v } else { ((v >> r) | (v << (esize - r))) & m }
}

fn replicate(elem: u64, esize: u32) -> u64 {
    let mut out = 0u64;
    let mut at = 0;
    while at < 64 {
        out |= elem << at;
        at += esize;
    }
    out
}

/// DecodeBitMasks(immN, imms, immr, immediate): (wmask, tmask), or None
/// where the pseudocode says UNDEFINED.
fn decode_bit_masks(
    n: u32,
    imms: u32,
    immr: u32,
    immediate: bool,
    datasize: u32,
) -> Option<(u64, u64)> {
    let combined = (n << 6) | (!imms & 0x3f);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    if len < 1 {
        return None;
    }
    let levels = ones(len) as u32;
    if immediate && (imms & levels) == levels {
        return None;
    }
    let s = imms & levels;
    let r = immr & levels;
    let diff = s.wrapping_sub(r) & 0x3f;
    let esize = 1u32 << len;
    if esize > datasize {
        return None;
    }
    let d = diff & levels;
    let welem = ones(s + 1);
    let telem = ones(d + 1);
    let wmask = replicate(ror(welem, r, esize), esize);
    let tmask = replicate(telem, esize);
    Some((wmask & ones(datasize), tmask & ones(datasize)))
}

/// AddWithCarry(x, y, carry): the result and NZCV.
fn add_with_carry(x: u64, y: u64, carry: u64, datasize: u32) -> (u64, u64) {
    let m = ones(datasize);
    let (x, y) = (x & m, y & m);
    let unsigned_sum = u128::from(x) + u128::from(y) + u128::from(carry);
    let sx = sign_extend(x, datasize);
    let sy = sign_extend(y, datasize);
    let signed_sum = i128::from(sx) + i128::from(sy) + i128::from(carry as i64);
    let result = (unsigned_sum as u64) & m;
    let n = (result >> (datasize - 1)) & 1;
    let z = u64::from(result == 0);
    let c = u64::from(u128::from(result) != unsigned_sum);
    let v = u64::from(i128::from(sign_extend(result, datasize)) != signed_sum);
    (result, n << 31 | z << 30 | c << 29 | v << 28)
}

fn sign_extend(v: u64, bits: u32) -> i64 {
    if bits >= 64 { v as i64 } else { ((v << (64 - bits)) as i64) >> (64 - bits) }
}

/// ShiftReg(reg, type, amount).
fn shift_reg(v: u64, ty: u32, amount: u32, datasize: u32) -> u64 {
    let m = ones(datasize);
    let v = v & m;
    let amount = amount % datasize;
    match ty {
        0 => (v << amount) & m,
        1 => v >> amount,
        2 => (sign_extend(v, datasize) >> amount) as u64 & m,
        _ => ror(v, amount, datasize),
    }
}

impl Sim {
    /// X[r] with 31 the zero register.
    fn xr(&self, r: u32) -> u64 {
        if r == 31 { 0 } else { self.x[r as usize] }
    }
    /// X[r] with 31 the stack pointer.
    fn xs(&self, r: u32) -> u64 {
        if r == 31 { self.sp } else { self.x[r as usize] }
    }
    fn set_xr(&mut self, r: u32, v: u64, datasize: u32) {
        if r != 31 {
            self.x[r as usize] = v & ones(datasize);
        }
    }
    fn set_xs(&mut self, r: u32, v: u64, datasize: u32) {
        if r == 31 {
            self.sp = v & ones(datasize);
        } else {
            self.x[r as usize] = v & ones(datasize);
        }
    }

    /// ConditionHolds(cond).
    pub fn holds(&self, cond: u32) -> bool {
        let (n, z, c, v) = (
            self.nzcv >> 31 & 1 != 0,
            self.nzcv >> 30 & 1 != 0,
            self.nzcv >> 29 & 1 != 0,
            self.nzcv >> 28 & 1 != 0,
        );
        let r = match cond >> 1 {
            0 => z,
            1 => c,
            2 => n,
            3 => v,
            4 => c && !z,
            5 => n == v,
            6 => n == v && !z,
            _ => true,
        };
        if cond & 1 != 0 && cond != 15 { !r } else { r }
    }

    /// Runs from `pc` over `code` (at `base`) until a stop.
    pub fn run(&mut self, code: &[u32], base: u64, mem: &mut dyn SimMem, limit: u64) -> Stop {
        for _ in 0..limit {
            let pc = self.pc;
            let at = pc.wrapping_sub(base) / 4;
            let Some(&w) =
                (pc >= base && pc.is_multiple_of(4)).then(|| code.get(at as usize)).flatten()
            else {
                return Stop::Undefined { pc, word: 0 };
            };
            self.pc = pc.wrapping_add(4);
            match self.step(w, pc, mem) {
                Ok(()) => self.retired += 1,
                Err(stop) => {
                    if !matches!(stop, Stop::Svc(_)) {
                        self.pc = pc;
                    }
                    return stop;
                }
            }
        }
        Stop::Limit
    }

    fn step(&mut self, w: u32, pc: u64, mem: &mut dyn SimMem) -> Result<(), Stop> {
        let undefined = Stop::Undefined { pc, word: w };
        let sf = bits(w, 31, 31);
        let ds = if sf == 1 { 64 } else { 32 };
        let (rd, rn, rm) = (bits(w, 4, 0), bits(w, 9, 5), bits(w, 20, 16));
        // Add/subtract (immediate).
        if w & 0x1f80_0000 == 0x1100_0000 {
            let (op, s) = (bits(w, 30, 30), bits(w, 29, 29));
            let mut imm = u64::from(bits(w, 21, 10));
            if bits(w, 22, 22) == 1 {
                imm <<= 12;
            }
            let x = self.xs(rn);
            let (y, carry) = if op == 1 { (!imm, 1) } else { (imm, 0) };
            let (r, flags) = add_with_carry(x, y, carry, ds);
            if s == 1 {
                self.nzcv = flags;
                self.set_xr(rd, r, ds);
            } else {
                self.set_xs(rd, r, ds);
            }
            return Ok(());
        }
        // Logical (immediate).
        if w & 0x1f80_0000 == 0x1200_0000 {
            let opc = bits(w, 30, 29);
            let n = bits(w, 22, 22);
            if sf == 0 && n == 1 {
                return Err(undefined);
            }
            let (imm, _) =
                decode_bit_masks(n, bits(w, 15, 10), bits(w, 21, 16), true, ds).ok_or(undefined)?;
            let x = self.xr(rn);
            let r = match opc {
                0 | 3 => x & imm,
                1 => x | imm,
                _ => x ^ imm,
            } & ones(ds);
            if opc == 3 {
                self.nzcv = ((r >> (ds - 1)) & 1) << 31 | u64::from(r == 0) << 30;
                self.set_xr(rd, r, ds);
            } else {
                self.set_xs(rd, r, ds);
            }
            return Ok(());
        }
        // Move wide.
        if w & 0x1f80_0000 == 0x1280_0000 {
            let opc = bits(w, 30, 29);
            let hw = bits(w, 22, 21);
            if sf == 0 && hw > 1 || opc == 1 {
                return Err(undefined);
            }
            let pos = hw * 16;
            let imm = u64::from(bits(w, 20, 5));
            let r = match opc {
                0 => !(imm << pos),
                2 => imm << pos,
                _ => (self.xr(rd) & !(0xffffu64 << pos)) | imm << pos,
            };
            self.set_xr(rd, r, ds);
            return Ok(());
        }
        // Bitfield.
        if w & 0x1f80_0000 == 0x1300_0000 {
            let opc = bits(w, 30, 29);
            let n = bits(w, 22, 22);
            if opc == 3 || n != sf {
                return Err(undefined);
            }
            let (immr, imms) = (bits(w, 21, 16), bits(w, 15, 10));
            let (wmask, tmask) = decode_bit_masks(n, imms, immr, false, ds).ok_or(undefined)?;
            let (inzero, extend) = match opc {
                0 => (true, true),
                1 => (false, false),
                _ => (true, false),
            };
            let dst = if inzero { 0 } else { self.xr(rd) };
            let src = self.xr(rn);
            let bot = (dst & !wmask) | (ror(src, immr, ds) & wmask);
            let top = if extend { if src >> imms & 1 != 0 { u64::MAX } else { 0 } } else { dst };
            let r = ((top & !tmask) | (bot & tmask)) & ones(ds);
            self.set_xr(rd, r, ds);
            return Ok(());
        }
        // Add/subtract (shifted register).
        if w & 0x1f20_0000 == 0x0b00_0000 {
            let (op, s) = (bits(w, 30, 30), bits(w, 29, 29));
            let ty = bits(w, 23, 22);
            let amount = bits(w, 15, 10);
            if ty == 3 || (sf == 0 && amount > 31) {
                return Err(undefined);
            }
            let x = self.xr(rn);
            let y = shift_reg(self.xr(rm), ty, amount, ds);
            let (y, carry) = if op == 1 { (!y, 1) } else { (y, 0) };
            let (r, flags) = add_with_carry(x, y, carry, ds);
            if s == 1 {
                self.nzcv = flags;
            }
            self.set_xr(rd, r, ds);
            return Ok(());
        }
        // Add/subtract with carry.
        if w & 0x1fe0_fc00 == 0x1a00_0000 {
            let (op, s) = (bits(w, 30, 30), bits(w, 29, 29));
            let x = self.xr(rn);
            let y = if op == 1 { !self.xr(rm) } else { self.xr(rm) };
            let (r, flags) = add_with_carry(x, y, self.nzcv >> 29 & 1, ds);
            if s == 1 {
                self.nzcv = flags;
            }
            self.set_xr(rd, r, ds);
            return Ok(());
        }
        // Logical (shifted register).
        if w & 0x1f00_0000 == 0x0a00_0000 {
            let opc = bits(w, 30, 29);
            let amount = bits(w, 15, 10);
            if sf == 0 && amount > 31 {
                return Err(undefined);
            }
            let mut y = shift_reg(self.xr(rm), bits(w, 23, 22), amount, ds);
            if bits(w, 21, 21) == 1 {
                y = !y & ones(ds);
            }
            let x = self.xr(rn);
            let r = match opc {
                0 | 3 => x & y,
                1 => x | y,
                _ => x ^ y,
            } & ones(ds);
            if opc == 3 {
                self.nzcv = ((r >> (ds - 1)) & 1) << 31 | u64::from(r == 0) << 30;
            }
            self.set_xr(rd, r, ds);
            return Ok(());
        }
        // Conditional select.
        if w & 0x1fe0_0800 == 0x1a80_0000 && bits(w, 29, 29) == 0 {
            let (op, op2) = (bits(w, 30, 30), bits(w, 10, 10));
            let r = if self.holds(bits(w, 15, 12)) {
                self.xr(rn)
            } else {
                let m = self.xr(rm);
                match (op, op2) {
                    (0, 0) => m,
                    (0, _) => m.wrapping_add(1),
                    (_, 0) => !m,
                    _ => m.wrapping_neg(),
                }
            };
            self.set_xr(rd, r, ds);
            return Ok(());
        }
        // Data processing (2 source): shifts by register.
        if w & 0x7fe0_f000 == 0x1ac0_2000 {
            let ty = bits(w, 11, 10);
            let amount = (self.xr(rm) % u64::from(ds)) as u32;
            let r = shift_reg(self.xr(rn), ty, amount, ds);
            self.set_xr(rd, r, ds);
            return Ok(());
        }
        // Data processing (2 source): UDIV, SDIV (a zero divisor gives
        // 0; the most negative over -1 wraps).
        if w & 0x7fe0_f800 == 0x1ac0_0800 {
            let (n, m) = (self.xr(rn) & ones(ds), self.xr(rm) & ones(ds));
            let r = if m == 0 {
                0
            } else if bits(w, 10, 10) == 0 {
                n / m
            } else {
                (sign_extend(n, ds).wrapping_div(sign_extend(m, ds))) as u64
            };
            self.set_xr(rd, r & ones(ds), ds);
            return Ok(());
        }
        // Data processing (3 source): MADD, MSUB, SMADDL, SMSUBL, SMULH,
        // UMADDL, UMSUBL, UMULH.
        if w & 0x1f00_0000 == 0x1b00_0000 {
            let (op31, o0, ra) = (bits(w, 23, 21), bits(w, 15, 15), bits(w, 14, 10));
            let (n, m, a) = (self.xr(rn), self.xr(rm), self.xr(ra));
            let r = match (sf, op31) {
                (_, 0) => {
                    let p = n.wrapping_mul(m);
                    if o0 == 0 { a.wrapping_add(p) } else { a.wrapping_sub(p) }
                }
                (1, 1) | (1, 5) => {
                    let p = if op31 == 1 {
                        (i64::from(n as u32 as i32) * i64::from(m as u32 as i32)) as u64
                    } else {
                        u64::from(n as u32) * u64::from(m as u32)
                    };
                    if o0 == 0 { a.wrapping_add(p) } else { a.wrapping_sub(p) }
                }
                (1, 2) if o0 == 0 => ((i128::from(n as i64) * i128::from(m as i64)) >> 64) as u64,
                (1, 6) if o0 == 0 => ((u128::from(n) * u128::from(m)) >> 64) as u64,
                _ => return Err(undefined),
            };
            self.set_xr(rd, r & ones(ds), ds);
            return Ok(());
        }
        // EXTR.
        if w & 0x7fa0_0000 == 0x1380_0000 {
            let lsb = bits(w, 15, 10);
            if bits(w, 22, 22) != sf || (sf == 0 && lsb > 31) {
                return Err(undefined);
            }
            let concat =
                (u128::from(self.xr(rn) & ones(ds)) << ds) | u128::from(self.xr(rm) & ones(ds));
            self.set_xr(rd, (concat >> lsb) as u64 & ones(ds), ds);
            return Ok(());
        }
        // Data processing (1 source): RBIT, CLZ.
        if w & 0x7fff_fc00 == 0x5ac0_0000 || w & 0x7fff_fc00 == 0x5ac0_1000 {
            let x = self.xr(rn) & ones(ds);
            let r = if bits(w, 12, 12) == 0 {
                x.reverse_bits() >> (64 - ds)
            } else {
                u64::from(x.leading_zeros()) - u64::from(64 - ds)
            };
            self.set_xr(rd, r, ds);
            return Ok(());
        }
        // Data processing (1 source): REV.
        if w & 0xffff_fc00 == 0x5ac0_0800 || w & 0xffff_fc00 == 0xdac0_0c00 {
            let r = if sf == 1 {
                self.xr(rn).swap_bytes()
            } else {
                u64::from((self.xr(rn) as u32).swap_bytes())
            };
            self.set_xr(rd, r, ds);
            return Ok(());
        }
        // LDP/STP of X registers: post-index, signed offset, pre-index.
        // A base of SP must be 16-byte aligned (SCTLR_ELx.SA0).
        if w & 0xfc00_0000 == 0xa800_0000 && (1..=3).contains(&bits(w, 25, 23)) {
            let (mode, load) = (bits(w, 25, 23), bits(w, 22, 22) == 1);
            let rt2 = bits(w, 14, 10);
            let off = sign_extend(u64::from(bits(w, 21, 15)), 7) * 8;
            let base = self.xs(rn);
            if rn == 31 && !base.is_multiple_of(16) {
                return Err(Stop::Align { pc, addr: base, write: !load });
            }
            let addr = if mode == 1 { base } else { base.wrapping_add(off as u64) };
            if load {
                let a = mem.load(addr, 8).map_err(|e| fault(pc, addr, false, e))?;
                let b = mem.load(addr + 8, 8).map_err(|e| fault(pc, addr + 8, false, e))?;
                self.set_xr(rd, a, 64);
                self.set_xr(rt2, b, 64);
            } else {
                let (a, b) = (self.xr(rd), self.xr(rt2));
                mem.store(addr, 8, a).map_err(|e| fault(pc, addr, true, e))?;
                mem.store(addr + 8, 8, b).map_err(|e| fault(pc, addr + 8, true, e))?;
            }
            if mode != 2 {
                self.set_xs(rn, base.wrapping_add(off as u64), 64);
            }
            return Ok(());
        }
        // ADR.
        if w & 0x9f00_0000 == 0x1000_0000 {
            let imm = u64::from(bits(w, 23, 5)) << 2 | u64::from(bits(w, 30, 29));
            self.set_xr(rd, pc.wrapping_add(sign_extend(imm, 21) as u64), 64);
            return Ok(());
        }
        // Load/store (unsigned immediate).
        if w & 0x3b00_0000 == 0x3900_0000 && bits(w, 26, 26) == 0 {
            let size = bits(w, 31, 30);
            let opc = bits(w, 23, 22);
            let bytes = 1usize << size;
            let addr = self.xs(rn).wrapping_add(u64::from(bits(w, 21, 10)) << size);
            match opc {
                0 => mem.store(addr, bytes, self.xr(rd)).map_err(|e| fault(pc, addr, true, e))?,
                1 => {
                    let v = mem.load(addr, bytes).map_err(|e| fault(pc, addr, false, e))?;
                    self.set_xr(rd, v, 64);
                }
                2 if size < 3 => {
                    let v = mem.load(addr, bytes).map_err(|e| fault(pc, addr, false, e))?;
                    self.set_xr(rd, sign_extend(v, 8 << size) as u64, 64);
                }
                _ => return Err(undefined),
            }
            return Ok(());
        }
        // LDR/STR (SIMD&FP, unsigned immediate) of Q, D and S.
        if w & 0x3f00_0000 == 0x3d00_0000 {
            let (size, opc) = (bits(w, 31, 30), bits(w, 23, 22));
            let (bytes, load) = match (size, opc) {
                (0, 3) => (16, true),
                (0, 2) => (16, false),
                (2 | 3, 1) => (1usize << size, true),
                (2 | 3, 0) => (1usize << size, false),
                _ => return Err(undefined),
            };
            let addr = self.xs(rn).wrapping_add(u64::from(bits(w, 21, 10)) * bytes as u64);
            let parts = bytes.div_ceil(8);
            let each = bytes.min(8);
            if load {
                let mut v = 0u128;
                for k in 0..parts {
                    let a = addr.wrapping_add(8 * k as u64);
                    let x = mem.load(a, each).map_err(|e| fault(pc, a, false, e))?;
                    v |= u128::from(x) << (64 * k);
                }
                self.v[rd as usize] = v;
            } else {
                let v = self.v[rd as usize];
                // All or nothing (a store split over two pages may write
                // its first part on a processor; the translator keeps
                // such stores from reaching one).
                for k in 0..parts {
                    let a = addr.wrapping_add(8 * k as u64);
                    mem.load(a, each).map_err(|e| fault(pc, a, true, e))?;
                }
                for k in 0..parts {
                    let a = addr.wrapping_add(8 * k as u64);
                    let x = (v >> (64 * k)) as u64 & ones(8 * each as u32);
                    mem.store(a, each, x).map_err(|e| fault(pc, a, true, e))?;
                }
            }
            return Ok(());
        }
        // The vector logical operations (16B).
        if let op @ (0x4e20_1c00 | 0x4e60_1c00 | 0x4ea0_1c00 | 0x4ee0_1c00 | 0x6e20_1c00) =
            w & 0xffe0_fc00
        {
            {
                let (n, m) = (self.v[rn as usize], self.v[rm as usize]);
                self.v[rd as usize] = match op {
                    0x4e20_1c00 => n & m,
                    0x4e60_1c00 => n & !m,
                    0x4ea0_1c00 => n | m,
                    0x4ee0_1c00 => n | !m,
                    _ => n ^ m,
                };
                return Ok(());
            }
        }
        // ADD, SUB, CMEQ (vector, 128 bits, any lane size).
        if let op @ (0x4e20_8400 | 0x6e20_8400 | 0x6e20_8c00) = w & 0xff20_fc00 & !(3 << 22) {
            {
                let esize = 8u32 << bits(w, 23, 22);
                let (n, m) = (self.v[rn as usize], self.v[rm as usize]);
                let mask = u128::from(ones(esize));
                let mut r = 0u128;
                for k in 0..128 / esize {
                    let a = (n >> (k * esize)) & mask;
                    let b = (m >> (k * esize)) & mask;
                    let e = match op {
                        0x4e20_8400 => a.wrapping_add(b) & mask,
                        0x6e20_8400 => a.wrapping_sub(b) & mask,
                        _ => {
                            if a == b {
                                mask
                            } else {
                                0
                            }
                        }
                    };
                    r |= e << (k * esize);
                }
                self.v[rd as usize] = r;
                return Ok(());
            }
        }
        // INS (element): imm5's lowest set bit the lane size, the
        // destination's index above it; imm4 the source's.
        if w & 0xffe0_8400 == 0x6e00_0400 {
            let imm5 = bits(w, 20, 16);
            let imm4 = bits(w, 14, 11);
            if imm5 & 15 == 0 {
                return Err(undefined);
            }
            let size = imm5.trailing_zeros();
            let esize = 8u32 << size;
            let (di, si) = (imm5 >> (size + 1), imm4 >> size);
            let m = u128::from(ones(esize));
            let src = (self.v[rn as usize] >> (si * esize)) & m;
            let d = self.v[rd as usize] & !(m << (di * esize));
            self.v[rd as usize] = d | src << (di * esize);
            return Ok(());
        }
        // UMOV Xd, Vn.D[i].
        if w & 0xffef_fc00 == 0x4e08_3c00 {
            let i = bits(w, 20, 20);
            let v = (self.v[rn as usize] >> (64 * i)) as u64;
            self.set_xr(rd, v, 64);
            return Ok(());
        }
        // SSHR, USHR, SHL (vector, 128 bits): immh's highest set bit the
        // lane size.
        if let op @ (0x4f00_0400 | 0x6f00_0400 | 0x4f00_5400) = w & 0xff80_fc00 {
            let immh = bits(w, 22, 19);
            if immh == 0 {
                return Err(undefined);
            }
            let esize = 8u32 << (31 - immh.leading_zeros());
            let immhb = bits(w, 22, 16);
            let mask = u128::from(ones(esize));
            let n = self.v[rn as usize];
            let mut r = 0u128;
            for k in 0..128 / esize {
                let a = ((n >> (k * esize)) & mask) as u64;
                let e = match op {
                    0x4f00_5400 => (a << (immhb - esize)) & ones(esize),
                    0x6f00_0400 => {
                        let sh = 2 * esize - immhb;
                        if sh >= 64 { 0 } else { a >> sh }
                    }
                    _ => {
                        let sh = (2 * esize - immhb).min(63);
                        (sign_extend(a, esize) >> sh) as u64 & ones(esize)
                    }
                };
                r |= u128::from(e) << (k * esize);
            }
            self.v[rd as usize] = r;
            return Ok(());
        }
        // EXT Vd.16B, Vn.16B, Vm.16B, #imm4.
        if w & 0xffe0_8400 == 0x6e00_0000 {
            let index = bits(w, 14, 11);
            let (n, m) = (self.v[rn as usize], self.v[rm as usize]);
            self.v[rd as usize] =
                if index == 0 { n } else { (n >> (8 * index)) | (m << (8 * (16 - index))) };
            return Ok(());
        }
        // ZIP1, ZIP2 (128 bits, any lane size).
        if let op @ (0x4e00_3800 | 0x4e00_7800) = w & 0xff20_fc00 & !(3 << 22) {
            let esize = 8u32 << bits(w, 23, 22);
            let lanes = 128 / esize;
            let base = if op == 0x4e00_7800 { lanes / 2 } else { 0 };
            let (n, m) = (self.v[rn as usize], self.v[rm as usize]);
            let mask = u128::from(ones(esize));
            let mut r = 0u128;
            for k in 0..lanes {
                let src = if k % 2 == 0 { n } else { m };
                let e = (src >> ((base + k / 2) * esize)) & mask;
                r |= e << (k * esize);
            }
            self.v[rd as usize] = r;
            return Ok(());
        }
        // CMGT (vector, 128 bits, any lane size).
        if w & 0xff20_fc00 & !(3 << 22) == 0x4e20_3400 {
            let esize = 8u32 << bits(w, 23, 22);
            let (n, m) = (self.v[rn as usize], self.v[rm as usize]);
            let mask = u128::from(ones(esize));
            let mut r = 0u128;
            for k in 0..128 / esize {
                let a = sign_extend(((n >> (k * esize)) & mask) as u64, esize);
                let b = sign_extend(((m >> (k * esize)) & mask) as u64, esize);
                if a > b {
                    r |= mask << (k * esize);
                }
            }
            self.v[rd as usize] = r;
            return Ok(());
        }
        // SQXTN(2), SQXTUN(2) to bytes or halfwords (FPSR.QC where a lane
        // saturates).
        if let op @ (0x0e21_4800 | 0x2e21_2800) = w & 0xbf3f_fc00
            && bits(w, 23, 22) <= 1
        {
            let size = bits(w, 23, 22);
            let esize = 8u32 << size;
            let upper = bits(w, 30, 30) == 1;
            let n = self.v[rn as usize];
            let (lo, hi) = if op == 0x0e21_4800 {
                (-(1i64 << (esize - 1)), (1i64 << (esize - 1)) - 1)
            } else {
                (0, (1i64 << esize) - 1)
            };
            let mut half = 0u128;
            for k in 0..64 / esize {
                let x = sign_extend(((n >> (k * 2 * esize)) as u64) & ones(2 * esize), 2 * esize);
                let s = x.clamp(lo, hi);
                if s != x {
                    self.fpsr |= fp::QC;
                }
                half |= u128::from(s as u64 & ones(esize)) << (k * esize);
            }
            self.v[rd as usize] = if upper {
                (self.v[rd as usize] & u128::from(u64::MAX)) | half << 64
            } else {
                half
            };
            return Ok(());
        }
        // XTN Vd.2S, Vn.2D: the 64-bit lanes' low halves.
        if w & 0xffff_fc00 == 0x0ea1_2800 {
            let n = self.v[rn as usize];
            self.v[rd as usize] = (n & 0xffff_ffff) | ((n >> 64) & 0xffff_ffff) << 32;
            return Ok(());
        }
        // UMULL Vd.2D, Vn.2S, Vm.2S.
        if w & 0xffe0_fc00 == 0x2ea0_c000 {
            let (n, m) = (self.v[rn as usize], self.v[rm as usize]);
            let lane = |v: u128, k: u32| (v >> (32 * k)) as u32 as u128;
            self.v[rd as usize] = (lane(n, 0) * lane(m, 0)) | ((lane(n, 1) * lane(m, 1)) << 64);
            return Ok(());
        }
        // FMOV: D to D, and between general and SIMD registers.
        match w & 0xffff_fc00 {
            0x1e60_4000 => {
                self.v[rd as usize] = u128::from(self.v[rn as usize] as u64);
                return Ok(());
            }
            0x9e67_0000 => {
                self.v[rd as usize] = u128::from(self.xr(rn));
                return Ok(());
            }
            0x1e27_0000 => {
                self.v[rd as usize] = u128::from(self.xr(rn) as u32);
                return Ok(());
            }
            0x9e66_0000 => {
                let v = self.v[rn as usize] as u64;
                self.set_xr(rd, v, 64);
                return Ok(());
            }
            0x1e26_0000 => {
                let v = self.v[rn as usize] as u32;
                self.set_xr(rd, u64::from(v), 64);
                return Ok(());
            }
            _ => {}
        }
        if let Some(r) = self.float(w) {
            return r.map_err(|()| undefined);
        }
        // LDAPR (load-acquire RCpc register): an ordered access.
        if w & 0x3fff_fc00 == 0x38bf_c000 {
            let bytes = 1usize << bits(w, 31, 30);
            let addr = self.xs(rn);
            if !self.align_lax && !addr.is_multiple_of(bytes as u64) {
                return Err(Stop::Align { pc, addr, write: false });
            }
            let v = mem.load(addr, bytes).map_err(|e| fault(pc, addr, false, e))?;
            self.set_xr(rd, v, 64);
            return Ok(());
        }
        // Atomic memory operations (FEAT_LSE): LDADD, LDCLR, LDEOR,
        // LDSET, SWP; acquire and release change nothing here (one
        // processor). Aligned or an alignment fault, as without
        // FEAT_LSE2; a fault is a write's (the access reads and writes).
        if w & 0x3f20_0c00 == 0x3820_0000 {
            let bytes = 1usize << bits(w, 31, 30);
            let m = ones(8 * bytes as u32);
            let addr = self.xs(rn);
            let s = self.xr(rm) & m;
            let op = match (bits(w, 15, 15), bits(w, 14, 12)) {
                (0, opc @ 0..=3) => opc,
                (1, 0) => 4,
                _ => return Err(undefined),
            };
            if !self.align_lax && !addr.is_multiple_of(bytes as u64) {
                return Err(Stop::Align { pc, addr, write: true });
            }
            let old = mem.load(addr, bytes).map_err(|e| fault(pc, addr, true, e))?;
            let new = match op {
                0 => old.wrapping_add(s),
                1 => old & !s,
                2 => old ^ s,
                3 => old | s,
                _ => s,
            } & m;
            mem.store(addr, bytes, new).map_err(|e| fault(pc, addr, true, e))?;
            self.set_xr(rd, old, 64);
            return Ok(());
        }
        // CAS (compare and swap, any of its orderings).
        if w & 0x3fa0_7c00 == 0x08a0_7c00 {
            let bytes = 1usize << bits(w, 31, 30);
            let m = ones(8 * bytes as u32);
            let addr = self.xs(rn);
            if !self.align_lax && !addr.is_multiple_of(bytes as u64) {
                return Err(Stop::Align { pc, addr, write: true });
            }
            let old = mem.load(addr, bytes).map_err(|e| fault(pc, addr, true, e))?;
            if old == self.xr(rm) & m {
                mem.store(addr, bytes, self.xr(rd) & m).map_err(|e| fault(pc, addr, true, e))?;
            }
            self.set_xr(rm, old, 64);
            return Ok(());
        }
        // CASP of two X registers (sz 1; the pairs even).
        if w & 0xffa0_7c00 == 0x4820_7c00 {
            if rm % 2 != 0 || rd % 2 != 0 || rm == 31 {
                return Err(undefined);
            }
            let addr = self.xs(rn);
            if !self.align_lax && !addr.is_multiple_of(16) {
                return Err(Stop::Align { pc, addr, write: true });
            }
            let lo = mem.load(addr, 8).map_err(|e| fault(pc, addr, true, e))?;
            let hi = mem.load(addr + 8, 8).map_err(|e| fault(pc, addr, true, e))?;
            if lo == self.xr(rm) && hi == self.xr(rm + 1) {
                let (nlo, nhi) = (self.xr(rd), self.xr(rd + 1));
                mem.store(addr, 8, nlo).map_err(|e| fault(pc, addr, true, e))?;
                mem.store(addr + 8, 8, nhi).map_err(|e| fault(pc, addr, true, e))?;
            }
            self.set_xr(rm, lo, 64);
            self.set_xr(rm + 1, hi, 64);
            return Ok(());
        }
        // Load-acquire / store-release register.
        if w & 0x3fbf_fc00 == 0x089f_fc00 {
            let size = bits(w, 31, 30);
            let bytes = 1usize << size;
            let load = bits(w, 22, 22) == 1;
            let addr = self.xs(rn);
            if !self.align_lax && !addr.is_multiple_of(bytes as u64) {
                return Err(Stop::Align { pc, addr, write: !load });
            }
            if load {
                let v = mem.load(addr, bytes).map_err(|e| fault(pc, addr, false, e))?;
                self.set_xr(rd, v, 64);
            } else {
                mem.store(addr, bytes, self.xr(rd)).map_err(|e| fault(pc, addr, true, e))?;
            }
            return Ok(());
        }
        // Branches.
        if w & 0x7c00_0000 == 0x1400_0000 {
            let off = sign_extend(u64::from(bits(w, 25, 0)), 26) * 4;
            if bits(w, 31, 31) == 1 {
                self.x[30] = pc.wrapping_add(4);
            }
            self.pc = pc.wrapping_add(off as u64);
            return Ok(());
        }
        if w & 0xff00_0010 == 0x5400_0000 {
            if self.holds(bits(w, 3, 0)) {
                let off = sign_extend(u64::from(bits(w, 23, 5)), 19) * 4;
                self.pc = pc.wrapping_add(off as u64);
            }
            return Ok(());
        }
        if w & 0x7e00_0000 == 0x3400_0000 {
            let v = self.xr(rd) & ones(ds);
            let nonzero = bits(w, 24, 24) == 1;
            if (v != 0) == nonzero {
                let off = sign_extend(u64::from(bits(w, 23, 5)), 19) * 4;
                self.pc = pc.wrapping_add(off as u64);
            }
            return Ok(());
        }
        if w & 0x7e00_0000 == 0x3600_0000 {
            let bit = bits(w, 31, 31) << 5 | bits(w, 23, 19);
            let set = self.xr(rd) >> bit & 1 != 0;
            if set == (bits(w, 24, 24) == 1) {
                let off = sign_extend(u64::from(bits(w, 18, 5)), 14) * 4;
                self.pc = pc.wrapping_add(off as u64);
            }
            return Ok(());
        }
        if w & 0xffff_fc1f == 0xd61f_0000 {
            self.pc = self.xr(rn);
            return Ok(());
        }
        // BLR, RET.
        if w & 0xffff_fc1f == 0xd63f_0000 {
            self.pc = self.xr(rn);
            self.x[30] = pc.wrapping_add(4);
            return Ok(());
        }
        if w & 0xffff_fc1f == 0xd65f_0000 {
            self.pc = self.xr(rn);
            self.rets += 1;
            return Ok(());
        }
        if w & 0xffe0_001f == 0xd400_0001 {
            return Err(Stop::Svc(bits(w, 20, 5) as u16));
        }
        if w & 0xffff_ffe0 == 0xd53b_4200 {
            self.set_xr(rd, self.nzcv, 64);
            return Ok(());
        }
        if w & 0xffff_ffe0 == 0xd51b_4200 {
            self.nzcv = self.xr(rd) & 0xf000_0000;
            return Ok(());
        }
        match w {
            0xd500_401f => {
                self.nzcv ^= 1 << 29;
                Ok(())
            }
            0xd503_201f | 0xd503_3bbf | 0xd503_39bf | 0xd503_3abf | 0xd503_3b9f | 0xd503_3fdf => {
                Ok(())
            }
            _ => Err(undefined),
        }
    }
}

impl Sim {
    /// The floating-point and other Advanced SIMD instructions of SSE's
    /// translation (`fp`), and FPCR/FPSR: None when `w` is none of them,
    /// Err when it is one under an FPCR the model does not cover.
    fn float(&mut self, w: u32) -> Option<Result<(), ()>> {
        use fp::{D, F, S};
        let (rd, rn, rm) =
            (bits(w, 4, 0) as usize, bits(w, 9, 5) as usize, bits(w, 20, 16) as usize);
        // MRS/MSR FPCR, FPSR.
        match w & 0xffff_ffe0 {
            0xd53b_4400 => {
                self.set_xr(rd as u32, self.fpcr, 64);
                return Some(Ok(()));
            }
            0xd53b_4420 => {
                self.set_xr(rd as u32, self.fpsr, 64);
                return Some(Ok(()));
            }
            0xd51b_4400 => {
                self.fpcr = self.xr(rd as u32);
                return Some(Ok(()));
            }
            0xd51b_4420 => {
                self.fpsr = self.xr(rd as u32) & 0xf800_009f;
                return Some(Ok(()));
            }
            _ => {}
        }
        // The rest needs no FP unit or a supported FPCR.
        // MVN Vd.16B; BSL; SXTL Vd.2D, Vn.2S; SQXTN Vd.2S, Vn.2D.
        match w & 0xffff_fc00 {
            0x6e20_5800 => {
                self.v[rd] = !self.v[rn];
                return Some(Ok(()));
            }
            0x0f20_a400 => {
                let v = self.v[rn];
                let lo = i64::from(v as u32 as i32) as u64;
                let hi = i64::from((v >> 32) as u32 as i32) as u64;
                self.v[rd] = u128::from(lo) | u128::from(hi) << 64;
                return Some(Ok(()));
            }
            0x0ea1_4800 => {
                let v = self.v[rn];
                let mut out = 0u128;
                for k in 0..2 {
                    let x = (v >> (64 * k)) as u64 as i64;
                    let s = x.clamp(i64::from(i32::MIN), i64::from(i32::MAX));
                    if s != x {
                        self.fpsr |= fp::QC;
                    }
                    out |= u128::from(s as u32) << (32 * k);
                }
                self.v[rd] = out;
                return Some(Ok(()));
            }
            _ => {}
        }
        if w & 0xffe0_fc00 == 0x6e60_1c00 {
            let (d, n, m) = (self.v[rd], self.v[rn], self.v[rm]);
            self.v[rd] = (d & n) | (!d & m);
            return Some(Ok(()));
        }
        // What follows is floating point.
        let ok = fp::supported(self.fpcr);
        let fmt = |sz: u32| if sz == 0 { S } else { D };
        let mut fpsr = self.fpsr;
        let mut u = fp::Fpu { fpcr: self.fpcr, fpsr: &mut fpsr };
        let (vn, vm) = (self.v[rn], self.v[rm]);
        let scalar = |v: u128, f: F| fp::lane(v, f, 0);
        let out: Option<u128>;
        let mut gpr: Option<(u64, u32)> = None;
        let mut nzcv: Option<u64> = None;
        if w & 0xff20_0c00 == 0x1e20_0800 && bits(w, 15, 14) == 0 && bits(w, 23, 23) == 0 {
            // FMUL/FDIV/FADD/FSUB (scalar).
            let f = fmt(bits(w, 22, 22));
            let r = u.arith(f, bits(w, 15, 12), scalar(vn, f), scalar(vm, f));
            out = Some(u128::from(r));
        } else if let op @ (0x4e20_d400 | 0x4ea0_d400 | 0x6e20_dc00 | 0x6e20_fc00) = w & 0xffa0_fc00
        {
            // FADD/FSUB/FMUL/FDIV (vector).
            let f = fmt(bits(w, 22, 22));
            let code = match op {
                0x4e20_d400 => 2,
                0x4ea0_d400 => 3,
                0x6e20_dc00 => 0,
                _ => 1,
            };
            let mut r = 0u128;
            for k in 0..fp::lanes(f) {
                let z = u.arith(f, code, fp::lane(vn, f, k), fp::lane(vm, f, k));
                r = fp::with_lane(r, f, k, z);
            }
            out = Some(r);
        } else if let op @ (0x5e20_e400 | 0x7e20_e400 | 0x7ea0_e400 | 0x4e20_e400 | 0x6e20_e400
        | 0x6ea0_e400) = w & 0xffa0_fc00
        {
            // FCMEQ/FCMGE/FCMGT, scalar and vector.
            use core::cmp::Ordering::{Equal, Greater};
            let f = fmt(bits(w, 22, 22));
            let vector = op & 0x1000_0000 == 0;
            let kind = op & 0x2080_0000;
            let n = if vector { fp::lanes(f) } else { 1 };
            let mut r = 0u128;
            for k in 0..n {
                let (a, b) = (fp::lane(vn, f, k), fp::lane(vm, f, k));
                let o = u.compare(f, a, b, kind != 0);
                let t = match kind {
                    0 => o == Some(Equal),
                    0x2000_0000 => matches!(o, Some(Equal | Greater)),
                    _ => o == Some(Greater),
                };
                r = fp::with_lane(r, f, k, if t { u64::MAX } else { 0 });
            }
            out = Some(r);
        } else if w & 0xffbf_fc00 == 0x1e21_c000 {
            let f = fmt(bits(w, 22, 22));
            out = Some(u128::from(u.sqrt(f, scalar(vn, f))));
        } else if w & 0xffbf_fc00 == 0x6ea1_f800 {
            let f = fmt(bits(w, 22, 22));
            let mut r = 0u128;
            for k in 0..fp::lanes(f) {
                r = fp::with_lane(r, f, k, u.sqrt(f, fp::lane(vn, f, k)));
            }
            out = Some(r);
        } else if w & 0xffbf_fc00 == 0x1e27_4000 {
            let f = fmt(bits(w, 22, 22));
            out = Some(u128::from(u.frintx(f, scalar(vn, f))));
        } else if w & 0xffbf_fc00 == 0x6e21_9800 {
            let f = fmt(bits(w, 22, 22));
            let mut r = 0u128;
            for k in 0..fp::lanes(f) {
                r = fp::with_lane(r, f, k, u.frintx(f, fp::lane(vn, f, k)));
            }
            out = Some(r);
        } else if w & 0xffff_fc00 == 0x1e22_c000 {
            out = Some(u128::from(u.convert(S, D, scalar(vn, S))));
        } else if w & 0xffff_fc00 == 0x1e62_4000 {
            out = Some(u128::from(u.convert(D, S, scalar(vn, D))));
        } else if w & 0xffff_fc00 == 0x0e61_7800 {
            // FCVTL Vd.2D, Vn.2S.
            let lo = u.convert(S, D, fp::lane(vn, S, 0));
            let hi = u.convert(S, D, fp::lane(vn, S, 1));
            out = Some(u128::from(lo) | u128::from(hi) << 64);
        } else if w & 0xffff_fc00 == 0x0e61_6800 {
            // FCVTN Vd.2S, Vn.2D.
            let lo = u.convert(D, S, fp::lane(vn, D, 0));
            let hi = u.convert(D, S, fp::lane(vn, D, 1));
            out = Some(u128::from(lo) | u128::from(hi) << 32);
        } else if w & 0xffa0_fc1f == 0x1e20_2000 || w & 0xffa0_fc1f == 0x1e20_2010 {
            // FCMP/FCMPE.
            use core::cmp::Ordering::{Equal, Greater, Less};
            let f = fmt(bits(w, 22, 22));
            let o = u.compare(f, scalar(vn, f), scalar(vm, f), w & 0x10 != 0);
            nzcv = Some(match o {
                None => 0x3000_0000,
                Some(Equal) => 0x6000_0000,
                Some(Less) => 0x8000_0000,
                Some(Greater) => 0x2000_0000,
            });
            out = None;
        } else if w & 0x7fbf_fc00 == 0x1e22_0000 {
            // SCVTF Sd/Dd, Wn/Xn.
            let f = fmt(bits(w, 22, 22));
            let x = self.xr(rn as u32);
            let v = if w >> 31 == 1 { x as i64 } else { i64::from(x as u32 as i32) };
            out = Some(u128::from(u.scvtf(f, v)));
        } else if w & 0x7fbf_fc00 == 0x1e38_0000 {
            // FCVTZS Wd/Xd, Sn/Dn.
            let f = fmt(bits(w, 22, 22));
            let b = if w >> 31 == 1 { 64 } else { 32 };
            gpr = Some((u.fcvtzs(f, scalar(vn, f), b), b));
            out = None;
        } else if w & 0xffbf_fc00 == 0x4e21_d800 {
            let f = fmt(bits(w, 22, 22));
            let bits_ = if f == S { 32 } else { 64 };
            let mut r = 0u128;
            for k in 0..fp::lanes(f) {
                let x = fp::lane(vn, f, k);
                let v = if bits_ == 32 { i64::from(x as u32 as i32) } else { x as i64 };
                r = fp::with_lane(r, f, k, u.scvtf(f, v));
            }
            out = Some(r);
        } else if w & 0xffbf_fc00 == 0x4ea1_b800 {
            let f = fmt(bits(w, 22, 22));
            let bits_ = if f == S { 32 } else { 64 };
            let mut r = 0u128;
            for k in 0..fp::lanes(f) {
                r = fp::with_lane(r, f, k, u.fcvtzs(f, fp::lane(vn, f, k), bits_));
            }
            out = Some(r);
        } else {
            return None;
        }
        if !ok {
            return Some(Err(()));
        }
        self.fpsr = fpsr;
        if let Some(r) = out {
            self.v[rd] = r;
        }
        if let Some((x, _)) = gpr {
            self.set_xr(rd as u32, x, 64);
        }
        if let Some(f) = nzcv {
            self.nzcv = f;
        }
        Some(Ok(()))
    }
}

fn fault(pc: u64, addr: u64, write: bool, e: MemErr) -> Stop {
    Stop::Fault { pc, addr, write, present: e == MemErr::Denied }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoMem;
    impl SimMem for NoMem {
        fn load(&mut self, _: u64, _: usize) -> Result<u64, MemErr> {
            Err(MemErr::NotPresent)
        }
        fn store(&mut self, _: u64, _: usize, _: u64) -> Result<(), MemErr> {
            Err(MemErr::NotPresent)
        }
    }

    #[test]
    fn add_with_carry_flags() {
        // 0x7fffffff + 1: V and N; 0xffffffff + 1: C and Z.
        assert_eq!(add_with_carry(0x7fff_ffff, 1, 0, 32), (0x8000_0000, 1 << 31 | 1 << 28));
        assert_eq!(add_with_carry(0xffff_ffff, 1, 0, 32), (0, 1 << 30 | 1 << 29));
        // 1 - 2 (SUBS): borrow, C clear.
        assert_eq!(add_with_carry(1, !2u64, 1, 64).1 & (1 << 29), 0);
    }
}
