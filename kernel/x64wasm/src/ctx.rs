//! The translated code's ABI: the thread's context block in linear
//! memory (registers, the lazy flags record, the budget, the exit's
//! details), the software TLB it reaches guest memory through, and the
//! exit codes a module's `run` returns (ARCHITECTURE "The translator to
//! WebAssembly": registers and flags, exits).
//!
//! A module's `run(ctx: i32, block: i32) -> i32` loads the registers and
//! the flags record from `ctx` into locals, runs blocks of its own until
//! one leaves, stores them back and returns the exit's code with
//! `Ctx::rip` the guest rip to go on at.

use x64emu::Cpu;
use x64emu::flags::{Flags, Op};

/// Offsets in the context block (bytes; `Ctx` is laid out to match).
pub const GPR: u32 = 0;
pub const RIP: u32 = 128;
pub const F_OP: u32 = 136;
pub const F_SIZE: u32 = 140;
pub const F_A: u32 = 144;
pub const F_B: u32 = 152;
pub const F_RES: u32 = 160;
pub const F_CARRY: u32 = 168;
pub const F_BITS: u32 = 176;
/// Guest instructions the call may still retire (i64): every block
/// entry checks it is above 0, every exit takes what the block retired.
pub const BUDGET: u32 = 184;
pub const FS_BASE: u32 = 192;
pub const GS_BASE: u32 = 200;
/// The TLB's address in linear memory (u32).
pub const TLB: u32 = 208;
/// The address of a u32 word (4-aligned) that, nonzero, makes the code
/// leave at its next block's entry: the thread's own word, which another
/// thread sets to have it pass through the user-return hook (an APC, a
/// suspension, its end). Read with `i32.atomic.load`.
pub const STOP_AT: u32 = 212;
/// A MEM exit's guest address and access (`MEM_WRITE` | size).
pub const EXIT_VA: u32 = 216;
pub const EXIT_KIND: u32 = 224;
/// The address of a u32 word holding the low half of the space's
/// generation (`GuestSpace::generation`), and the value it had when this
/// thread's TLB was filled (`GEN`): a block entry that finds them
/// different leaves (BUDGET), so a thread looping in translated code
/// stops using entries another thread's unmap or protect made stale, and
/// stops running a module whose code was written, at its next block.
/// Read with `i32.atomic.load`.
pub const GEN_AT: u32 = 228;
pub const GEN: u32 = 232;
/// XMM0-XMM15, 16 bytes each (little-endian, `Cpu::xmm`'s values).
pub const XMM: u32 = 240;
/// MXCSR (u32): translated code reads it where an instruction depends
/// on it and writes the flags it raises into it.
pub const MXCSR: u32 = 496;
/// The blocks of the module that ran (u64, bit j for block j), with
/// `Options::blocks_run`: each block that passes its entry's checks sets
/// its bit (the measure of how many of a region's blocks ever run).
/// Untouched without it.
pub const RAN: u32 = 504;
/// The size of the block.
pub const CTX_SIZE: usize = 512;

/// `EXIT_KIND`'s write bit (the low byte is the access's size).
pub const MEM_WRITE: u32 = 0x100;

/// Exit codes (`run`'s result). `Ctx::rip` is:
pub mod exit {
    /// The next guest rip, which this module has no block for (a
    /// direct branch out of it, an indirect one, a return).
    pub const NEXT: i32 = 1;
    /// The instruction at rip is the interpreter's: not translated, or
    /// a case the translation leaves to it when it runs (a division
    /// that faults or overflows, a count it does not handle).
    pub const INTERP: i32 = 2;
    /// The instruction at rip reached memory the TLB does not cover
    /// (`EXIT_VA`, `EXIT_KIND`): a missing entry, a page boundary, a
    /// page it may not write (its code translated, read-only, absent).
    /// Nothing of it ran.
    pub const MEM: i32 = 3;
    /// The budget is spent, the stop word was set or the space's
    /// generation moved: rip is the block that was about to run, nothing
    /// of it ran.
    pub const BUDGET: i32 = 4;
    /// The block index given to `run` is not one of the module's.
    pub const BAD: i32 = 5;
}

/// The software TLB: `TLB_ENTRIES` entries of `TLB_ENTRY` bytes,
/// direct-mapped by page number. An entry holds the page (its guest
/// address) under which it may be read (`T_READ`) and written
/// (`T_WRITE`; `T_INVALID` when not), and the value that added to the
/// guest address's low 32 bits gives the byte's address in linear
/// memory (`T_ADDEND`).
pub const TLB_ENTRIES: u32 = 256;
pub const TLB_ENTRY: u32 = 32;
pub const TLB_BYTES: usize = (TLB_ENTRIES * TLB_ENTRY) as usize;
pub const T_READ: u32 = 0;
pub const T_WRITE: u32 = 8;
pub const T_ADDEND: u32 = 16;
/// A tag no access matches (not page-aligned).
pub const T_INVALID: u64 = 1;
pub const PAGE: u64 = 0x1000;

/// The TLB entry of a guest address: its offset in the TLB.
pub fn tlb_slot(va: u64) -> usize {
    (((va >> 12) as u32 & (TLB_ENTRIES - 1)) * TLB_ENTRY) as usize
}

/// The flags record's operation codes (`F_OP`): `x64emu::flags::Op` in
/// its order.
pub fn op_code(op: Op) -> u32 {
    match op {
        Op::Bits => 0,
        Op::Add => 1,
        Op::Adc => 2,
        Op::Sub => 3,
        Op::Sbb => 4,
        Op::Logic => 5,
        Op::Inc => 6,
        Op::Dec => 7,
    }
}

pub fn op_of(code: u32) -> Option<Op> {
    Some(match code {
        0 => Op::Bits,
        1 => Op::Add,
        2 => Op::Adc,
        3 => Op::Sub,
        4 => Op::Sbb,
        5 => Op::Logic,
        6 => Op::Inc,
        7 => Op::Dec,
        _ => return None,
    })
}

/// The context block as Rust sees it (`#[repr(C)]`, the offsets above).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Ctx {
    pub gpr: [u64; 16],
    pub rip: u64,
    pub f_op: u32,
    pub f_size: u32,
    pub f_a: u64,
    pub f_b: u64,
    pub f_res: u64,
    pub f_carry: u64,
    pub f_bits: u64,
    pub budget: i64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub tlb: u32,
    pub stop_at: u32,
    pub exit_va: u64,
    pub exit_kind: u32,
    pub gen_at: u32,
    pub gen_: u32,
    pub pad: u32,
    /// The XMM registers as two little-endian halves each (no u128
    /// here: its alignment differs between targets).
    pub xmm: [[u64; 2]; 16],
    pub mxcsr: u32,
    pub pad2: u32,
    pub ran: u64,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(offset_of!(Ctx, rip) == RIP as usize);
    assert!(offset_of!(Ctx, f_op) == F_OP as usize);
    assert!(offset_of!(Ctx, f_size) == F_SIZE as usize);
    assert!(offset_of!(Ctx, f_a) == F_A as usize);
    assert!(offset_of!(Ctx, f_b) == F_B as usize);
    assert!(offset_of!(Ctx, f_res) == F_RES as usize);
    assert!(offset_of!(Ctx, f_carry) == F_CARRY as usize);
    assert!(offset_of!(Ctx, f_bits) == F_BITS as usize);
    assert!(offset_of!(Ctx, budget) == BUDGET as usize);
    assert!(offset_of!(Ctx, fs_base) == FS_BASE as usize);
    assert!(offset_of!(Ctx, gs_base) == GS_BASE as usize);
    assert!(offset_of!(Ctx, tlb) == TLB as usize);
    assert!(offset_of!(Ctx, stop_at) == STOP_AT as usize);
    assert!(offset_of!(Ctx, exit_va) == EXIT_VA as usize);
    assert!(offset_of!(Ctx, exit_kind) == EXIT_KIND as usize);
    assert!(offset_of!(Ctx, gen_at) == GEN_AT as usize);
    assert!(offset_of!(Ctx, gen_) == GEN as usize);
    assert!(offset_of!(Ctx, xmm) == XMM as usize);
    assert!(offset_of!(Ctx, mxcsr) == MXCSR as usize);
    assert!(offset_of!(Ctx, ran) == RAN as usize);
    assert!(size_of::<Ctx>() == CTX_SIZE);
};

impl Ctx {
    /// The interpreter's state into the block: registers, rip, the flags
    /// record as it is (so a program cannot tell the two apart), FS/GS.
    pub fn load(&mut self, cpu: &Cpu) {
        self.gpr = cpu.gpr;
        self.rip = cpu.rip;
        let f = &cpu.flags;
        self.f_op = op_code(f.op);
        self.f_size = u32::from(f.size);
        self.f_a = f.a;
        self.f_b = f.b;
        self.f_res = f.res;
        self.f_carry = f.carry;
        self.f_bits = f.bits;
        self.fs_base = cpu.fs_base;
        self.gs_base = cpu.gs_base;
        for (x, &v) in self.xmm.iter_mut().zip(&cpu.xmm) {
            *x = [v as u64, (v >> 64) as u64];
        }
        self.mxcsr = cpu.mxcsr;
    }

    /// The block's state back into the interpreter's. Err: a flags
    /// record translated code cannot have written (a translator bug).
    pub fn store(&self, cpu: &mut Cpu) -> Result<(), u32> {
        let op = op_of(self.f_op).ok_or(self.f_op)?;
        let size = match self.f_size {
            1 | 2 | 4 | 8 => self.f_size as u8,
            other => return Err(other),
        };
        cpu.gpr = self.gpr;
        cpu.rip = self.rip;
        cpu.flags = Flags {
            op,
            size,
            a: self.f_a,
            b: self.f_b,
            res: self.f_res,
            carry: self.f_carry,
            bits: self.f_bits,
        };
        for (v, x) in cpu.xmm.iter_mut().zip(&self.xmm) {
            *v = u128::from(x[0]) | (u128::from(x[1]) << 64);
        }
        cpu.mxcsr = self.mxcsr;
        Ok(())
    }

    /// Its bytes, little-endian (the layout above).
    pub fn to_bytes(&self) -> [u8; CTX_SIZE] {
        let mut b = [0u8; CTX_SIZE];
        for (k, g) in self.gpr.iter().enumerate() {
            b[k * 8..k * 8 + 8].copy_from_slice(&g.to_le_bytes());
        }
        let mut put = |at: u32, v: &[u8]| b[at as usize..at as usize + v.len()].copy_from_slice(v);
        put(RIP, &self.rip.to_le_bytes());
        put(F_OP, &self.f_op.to_le_bytes());
        put(F_SIZE, &self.f_size.to_le_bytes());
        put(F_A, &self.f_a.to_le_bytes());
        put(F_B, &self.f_b.to_le_bytes());
        put(F_RES, &self.f_res.to_le_bytes());
        put(F_CARRY, &self.f_carry.to_le_bytes());
        put(F_BITS, &self.f_bits.to_le_bytes());
        put(BUDGET, &self.budget.to_le_bytes());
        put(FS_BASE, &self.fs_base.to_le_bytes());
        put(GS_BASE, &self.gs_base.to_le_bytes());
        put(TLB, &self.tlb.to_le_bytes());
        put(STOP_AT, &self.stop_at.to_le_bytes());
        put(EXIT_VA, &self.exit_va.to_le_bytes());
        put(EXIT_KIND, &self.exit_kind.to_le_bytes());
        put(GEN_AT, &self.gen_at.to_le_bytes());
        put(GEN, &self.gen_.to_le_bytes());
        for (k, x) in self.xmm.iter().enumerate() {
            put(XMM + 16 * k as u32, &x[0].to_le_bytes());
            put(XMM + 16 * k as u32 + 8, &x[1].to_le_bytes());
        }
        put(MXCSR, &self.mxcsr.to_le_bytes());
        put(RAN, &self.ran.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8; CTX_SIZE]) -> Ctx {
        let q = |at: u32| {
            let mut v = [0u8; 8];
            v.copy_from_slice(&b[at as usize..at as usize + 8]);
            u64::from_le_bytes(v)
        };
        let d = |at: u32| {
            let mut v = [0u8; 4];
            v.copy_from_slice(&b[at as usize..at as usize + 4]);
            u32::from_le_bytes(v)
        };
        let mut gpr = [0u64; 16];
        for (k, g) in gpr.iter_mut().enumerate() {
            *g = q(GPR + 8 * k as u32);
        }
        let mut xmm = [[0u64; 2]; 16];
        for (k, x) in xmm.iter_mut().enumerate() {
            *x = [q(XMM + 16 * k as u32), q(XMM + 16 * k as u32 + 8)];
        }
        Ctx {
            gpr,
            rip: q(RIP),
            f_op: d(F_OP),
            f_size: d(F_SIZE),
            f_a: q(F_A),
            f_b: q(F_B),
            f_res: q(F_RES),
            f_carry: q(F_CARRY),
            f_bits: q(F_BITS),
            budget: q(BUDGET) as i64,
            fs_base: q(FS_BASE),
            gs_base: q(GS_BASE),
            tlb: d(TLB),
            stop_at: d(STOP_AT),
            exit_va: q(EXIT_VA),
            exit_kind: d(EXIT_KIND),
            gen_at: d(GEN_AT),
            gen_: d(GEN),
            pad: 0,
            xmm,
            mxcsr: d(MXCSR),
            pad2: 0,
            ran: q(RAN),
        }
    }
}

/// One TLB entry's bytes: `page` readable (and writable when `write`)
/// at `host`, its frame's address in linear memory.
pub fn tlb_entry(page: u64, host: u32, read: bool, write: bool) -> [u8; TLB_ENTRY as usize] {
    let mut e = [0u8; TLB_ENTRY as usize];
    let r = if read { page } else { T_INVALID };
    let w = if write && read { page } else { T_INVALID };
    e[0..8].copy_from_slice(&r.to_le_bytes());
    e[8..16].copy_from_slice(&w.to_le_bytes());
    e[16..20].copy_from_slice(&host.wrapping_sub(page as u32).to_le_bytes());
    e
}

/// An empty entry.
pub fn tlb_empty() -> [u8; TLB_ENTRY as usize] {
    tlb_entry(0, 0, false, false)
}
