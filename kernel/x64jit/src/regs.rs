//! The translated code's register state (ARCHITECTURE "The x64 JIT on
//! ARM64"): which AArch64 register holds what of the x86-64 thread, the
//! private `svc` numbers of its exits, and RFLAGS at a block boundary
//! (`to_rflags`, `from_rflags`), which the kernel uses to go between
//! the translated code's frame and the x64 registers the NT layer and
//! the interpreter take.

use x64emu::flags::{AF, CF, OF, PF, SF, STATUS, ZF};

use crate::a64::R;

/// x0-x15: rax..r15 in CONTEXT order (so rsp is x4).
pub const fn gpr(x86: u8) -> R {
    R(x86 & 15)
}
/// In a block of 32-bit code (`translate::Options::m32`): FS's base,
/// the TEB32, in x15. 32-bit code cannot name r8-r15, so its blocks
/// never touch x8-x15: the kernel keeps the thread's r8-r15 aside while
/// they run and puts FS's base in x15 at each entry.
pub const FS32: R = R(15);
/// The guest rip at an exit (and an indirect branch's target).
pub const RIP: R = R(16);
/// Scratch for one instruction (an immediate, a flag fix-up).
pub const SCRATCH: R = R(17);
/// The TEB: the x64 GS base (the kernel keeps it there, as for an ARM64
/// thread).
pub const TEB: R = R(18);
/// RFLAGS' bits other than the six status flags (DF, TF, IF, AC, ID,
/// the reserved bit 1).
pub const OTHER: R = R(19);
/// AF's source: AF is bit 4 of `AF_SRC ^ PF_SRC`.
pub const AF_SRC: R = R(20);
/// PF's source: PF is the parity of its low byte (set when even).
pub const PF_SRC: R = R(21);
/// Temporaries of one instruction.
pub const T0: R = R(22);
pub const T1: R = R(23);
pub const T2: R = R(24);
pub const T3: R = R(25);
pub const T4: R = R(26);

/// The indirect-branch table's base (a chained block's lookup, ROADMAP
/// XT step 2's step 8): `TABLE_SLOTS` words, each the address of a
/// block's checked entry or of the cache's miss stub (`svc NEXT`). One
/// table per mode (`TABLES`, 32-bit code's after 64-bit code's): a
/// block's check compares rips alone, so an indirect exit must only
/// ever find blocks of its own mode, which the kernel gives each chain
/// by its mode's table.
pub const TABLE: R = R(27);
/// The tables: 64-bit code's, then 32-bit code's (`table_of`).
pub const TABLES: usize = 2;
/// The offset of a mode's table from the first.
pub const fn table_of(m32: bool) -> u64 {
    if m32 { (TABLE_SLOTS * 8) as u64 } else { 0 }
}
/// The budget of guest instructions left: each block subtracts its count
/// at its entry and leaves by BUDGET when the result is negative (the
/// count added back). The kernel marks it at an IRQ (`MARK`) so a chain
/// ends at the next block.
pub const BUDGET: R = R(28);
/// MXCSR (its low 32 bits): the kernel puts the thread's in at an entry
/// and takes it back at the exit (`fp::mxcsr_after` merges PE from
/// FPSR.IXC); LDMXCSR writes it, STMXCSR reads it. Its rounding and
/// masks are FPCR's and FPSR's in translated code (`fp`).
pub const MXCSR: R = R(29);
/// The return-address stack (`translate`'s CALL and RET, chained): SP
/// points at its top, 16-byte entries of a guest return address and the
/// host address of the calling block's exit to it, growing down. The
/// kernel gives SP an address `RAS_ALIGN`-aligned at each entry (an
/// empty stack); the `RAS_BYTES` below it hold the entries, so SP's bit
/// 8 is clear exactly when the stack is empty, and a push past the
/// bottom wraps to the top (`RAS_WRAP`, ORR into SP), overwriting the
/// oldest entry. Nothing in it is trusted: a RET takes an entry only when
/// its guest address is the one it popped from the guest's stack.
pub const RAS_BYTES: u64 = 0x100;
pub const RAS_ALIGN: u64 = 0x200;
pub const RAS_WRAP: u64 = 0x100;
pub const RAS_EMPTY_BIT: u32 = 8;
/// Where the kernel keeps it: below this offset in the thread's TEB,
/// past the x64 TEB's structure (which ends before 0x1900).
pub const RAS_TEB_TOP: u64 = 0x1a00;
/// Slots of the table, and the slot of a rip: `(rip ^ rip >> 12)`'s low
/// bits (the translated probe computes the same).
pub const TABLE_BITS: u32 = 12;
pub const TABLE_SLOTS: usize = 1 << TABLE_BITS;
pub const fn table_slot(rip: u64) -> usize {
    ((rip ^ rip >> 12) & (TABLE_SLOTS as u64 - 1)) as usize
}
/// What the kernel subtracts from a budget to end a chain at its next
/// block (bit 63 set while the budget stays far from wrapping); a budget
/// below `-MARK / 2` is marked, and `MARK` added back is what is left.
pub const MARK: u64 = 1 << 62;

/// The exits' `svc` immediates (NT's system call numbers are below
/// 0x1000; the kernel tells an exit by its address, in the code cache).
pub mod exit {
    /// To the next block: x16 its rip.
    pub const NEXT: u16 = 0xf000;
    /// SYSCALL: x16 the rip after it (the kernel sets rcx and r11).
    pub const SYSCALL: u16 = 0xf001;
    /// The interpreter runs the instruction at x16.
    pub const INTERP: u16 = 0xf002;
    /// An exception: x16 the rip it reports, x17 its vector.
    pub const EXC: u16 = 0xf003;
    /// The budget ran out (or was marked) at a block's entry: x16 that
    /// block's rip, nothing of it run, the budget as before it.
    pub const BUDGET: u16 = 0xf004;
    /// A floating-point instruction whose result the processor's
    /// arithmetic cannot give exactly as SSE's (a NaN, a denormal, an
    /// exception flag other than PE: `fp`): the interpreter runs it from
    /// the state at its start, which the `svc`'s point names (as for a
    /// fault). Nothing of it was written; FPSR is as before it.
    pub const FALLBACK: u16 = 0xf005;
    pub const FIRST: u16 = NEXT;
    pub const LAST: u16 = FALLBACK;
}

/// SSE's floating point on the processor's (ARCHITECTURE "The x64 JIT
/// on ARM64", "Floating point"): FPCR from MXCSR at each entry into
/// translated code, FPSR's cumulative flags checked after each
/// instruction, PE taken back into MXCSR at the exit.
///
/// The processor computes with FZ set (a denormal source is flushed with
/// IDC, a result tiny before rounding is flushed with UFC), DN and AH
/// clear, and the rounding of MXCSR.RC. Its result is SSE's exactly
/// when FPSR shows nothing but IXC: no SNaN (IOC), no invalid operation,
/// no division by zero, no overflow, no tiny result, no denormal source;
/// a QNaN source propagates as SSE's does (the first source's when both
/// are, its payload kept). Anything else is the interpreter's (exit
/// `FALLBACK`), and so are DAZ, FTZ and every unmasked exception, which
/// only change what happens in those cases. Only an unmasked PE (the
/// one flag the processor's result is kept with) must stop every
/// instruction: the kernel enters with IDC already set, so each one
/// falls back.
pub mod fp {
    /// FPSR's cumulative exception bits.
    pub const IOC: u64 = 1 << 0;
    pub const DZC: u64 = 1 << 1;
    pub const OFC: u64 = 1 << 2;
    pub const UFC: u64 = 1 << 3;
    pub const IXC: u64 = 1 << 4;
    pub const IDC: u64 = 1 << 7;
    /// FPSR.QC (SQXTN saturated).
    pub const QC: u64 = 1 << 27;
    /// FPCR.FZ and the RMode field's shift.
    pub const FZ: u64 = 1 << 24;
    pub const RMODE_SHIFT: u32 = 22;
    /// MXCSR's PE and PM.
    const MXCSR_PE: u32 = 1 << 5;
    const MXCSR_PM: u32 = 1 << 12;

    /// FPCR for translated code under `mxcsr`: FZ, and RC's rounding
    /// (x86's nearest, down, up, toward zero are Arm's RN, RM, RP, RZ:
    /// 0, 2, 1, 3).
    pub const fn fpcr(mxcsr: u32) -> u64 {
        let rmode = match (mxcsr >> 13) & 3 {
            0 => 0,
            1 => 2,
            2 => 1,
            _ => 3,
        };
        FZ | rmode << RMODE_SHIFT
    }

    /// FPSR at an entry: clear, or IDC when PE is unmasked (every
    /// floating-point instruction then falls back: the interpreter
    /// raises #XM where it is inexact).
    pub const fn fpsr(mxcsr: u32) -> u64 {
        if mxcsr & MXCSR_PM == 0 { IDC } else { 0 }
    }

    /// MXCSR after translated code that left `fpsr`: PE where an
    /// instruction kept was inexact.
    pub const fn mxcsr_after(mxcsr: u32, fpsr: u64) -> u32 {
        if fpsr & IXC != 0 { mxcsr | MXCSR_PE } else { mxcsr }
    }

    /// The bits that make a floating-point instruction fall back (an AND
    /// mask: every bit but IXC, as a logical immediate).
    pub const FALLS_BACK: u64 = !IXC;
}

/// PSTATE's NZCV bits as MRS NZCV and SPSR hold them.
pub const N: u64 = 1 << 31;
pub const Z: u64 = 1 << 30;
pub const C: u64 = 1 << 29;
pub const V: u64 = 1 << 28;
pub const NZCV: u64 = N | Z | C | V;

/// The flag state of translated code at a block boundary (C in x86's
/// sense) or at a point inside a block (`inverted`: C is x86's CF
/// inverted, as SUBS leaves it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlagState {
    pub nzcv: u64,
    pub other: u64,
    pub af_src: u64,
    pub pf_src: u64,
}

/// RFLAGS from the translated code's flag state.
pub fn to_rflags(s: &FlagState, inverted: bool) -> u64 {
    let mut f = (s.other & !STATUS) | 2;
    if s.nzcv & N != 0 {
        f |= SF;
    }
    if s.nzcv & Z != 0 {
        f |= ZF;
    }
    if (s.nzcv & C != 0) != inverted {
        f |= CF;
    }
    if s.nzcv & V != 0 {
        f |= OF;
    }
    if (s.pf_src as u8).count_ones().is_multiple_of(2) {
        f |= PF;
    }
    if (s.af_src ^ s.pf_src) & AF != 0 {
        f |= AF;
    }
    f
}

/// The flag state (at a block boundary) that `to_rflags` reads as
/// `rflags`.
pub fn from_rflags(rflags: u64) -> FlagState {
    let mut nzcv = 0;
    for (flag, bit) in [(SF, N), (ZF, Z), (CF, C), (OF, V)] {
        if rflags & flag != 0 {
            nzcv |= bit;
        }
    }
    // An even byte (0) when PF is set, an odd one (1) when not.
    let pf_src = u64::from(rflags & PF == 0);
    let af_src = pf_src ^ (rflags & AF);
    FlagState { nzcv, other: rflags & !STATUS, af_src, pf_src }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rflags_round_trip() {
        // Every combination of the status flags, with DF and IF.
        for bits in 0u64..64 {
            let mut f = 0x202 | x64emu::flags::DF;
            for (k, flag) in [CF, PF, AF, ZF, SF, OF].into_iter().enumerate() {
                if bits >> k & 1 != 0 {
                    f |= flag;
                }
            }
            let s = from_rflags(f);
            assert_eq!(to_rflags(&s, false), f, "{f:#x}");
            // The same state with C inverted reads CF inverted.
            let flipped = FlagState { nzcv: s.nzcv ^ C, ..s };
            assert_eq!(to_rflags(&flipped, true), f, "{f:#x} inverted");
        }
    }

    #[test]
    fn floating_point_control() {
        // RC to RMode, FZ always.
        assert_eq!(fp::fpcr(0x1f80), fp::FZ);
        assert_eq!(fp::fpcr(0x1f80 | 1 << 13), fp::FZ | 2 << 22);
        assert_eq!(fp::fpcr(0x1f80 | 2 << 13), fp::FZ | 1 << 22);
        assert_eq!(fp::fpcr(0x1f80 | 3 << 13 | 1 << 6 | 1 << 15), fp::FZ | 3 << 22);
        // Unmasked PE: every instruction falls back.
        assert_eq!(fp::fpsr(0x1f80), 0);
        assert_eq!(fp::fpsr(0x0f80), fp::IDC);
        assert_ne!(fp::fpsr(0x0f80) & fp::FALLS_BACK, 0);
        assert_eq!(fp::mxcsr_after(0x1f80, fp::IXC), 0x1fa0);
        assert_eq!(fp::mxcsr_after(0x1f80, 0), 0x1f80);
        assert!(crate::a64::logical_imm(crate::a64::W::X64, fp::FALLS_BACK).is_some());
    }

    #[test]
    fn parity_and_adjust_from_sources() {
        // 0x10 + 0x10: result 0x20 (one bit: odd parity), AF from bit 4.
        let s = FlagState { nzcv: 0, other: 2, af_src: 0x10 ^ 0x10, pf_src: 0x20 };
        assert_eq!(to_rflags(&s, false) & (PF | AF), 0);
        let s = FlagState { nzcv: 0, other: 2, af_src: 0x08 ^ 0x08, pf_src: 0x10 };
        assert_eq!(to_rflags(&s, false) & (PF | AF), AF);
        let s = FlagState { nzcv: 0, other: 2, af_src: 0, pf_src: 0x303 };
        assert_eq!(to_rflags(&s, false) & PF, PF);
    }
}
