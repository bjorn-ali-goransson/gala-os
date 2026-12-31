//! The short way through the common instructions, for a platform whose
//! memory only this processor changes (`Local`: gala micro, a
//! microcontroller). `run_local` gives what `run` gives, to the bit; it
//! differs in cost alone.
//!
//! - An instruction is decoded once into 16 bytes (`Decoded`) and kept in a
//!   `Cache`, which the platform owns and keeps right (`Local`'s rules).
//! - `fast` executes the common forms of the common instructions, with the
//!   operands' bytes borrowed from the platform (`Local::at`), 32 bits at a
//!   time where 64 are not needed.
//! - Whatever it cannot do whole (a page that is not at hand, a fault, a
//!   rare form) it leaves untouched to `exec`, the one place that says what
//!   an instruction does: `fast` looks at everything that can fail before
//!   it changes anything, so nothing is ever half done.
//!
//! Compatibility mode and single steps (TF) are `run`'s alone.

use crate::cpu::{Bus, CS64, Cpu, Exit, RAX, RBP, RCX, RDI, RDX, RSI, RSP};
use crate::decode::{
    ADDRSIZE, Insn, LOCK, MAX_LEN, Map, NONE, OPSIZE, RIP, Seg, decode_here, decode_in,
};
use crate::exec::{Linear, run, step_counted};
use crate::flags::{CF, DF, Flags, OF, Op, STATUS, TF, parity};
use crate::single;
#[cfg(feature = "doubles")]
use crate::{double, vector};

/// Memory nothing else changes while the interpreter runs: one processor
/// runs programs, and whatever else writes their memory does so between
/// two calls of `run_local` and through the same doors. So a locked
/// instruction is an ordinary one, and a decoded instruction stays right
/// until its bytes or their protection change.
///
/// **The rules for `cached`**: what `keep` was given for an address may be
/// returned as long as the program may execute there and the bytes are the
/// ones it was decoded from. The platform calls `Cache::written` for every
/// write to a page that can be executed, by whomever (`Bus::store`,
/// `Bus::cmpxchg`, a system call), and `Cache::clear` when executable pages
/// are unmapped, remapped or protected otherwise. Forgetting is always
/// allowed.
///
/// A platform with several processors must not implement this: a write by
/// another one would have to reach this one's cache, and `at_mut` is not
/// atomic.
pub trait Local: Bus {
    /// The `N` bytes at `addr`, if the program may read them and they lie
    /// in a row; None: `Bus::load` finds out more.
    fn at<const N: usize>(&mut self, addr: u64) -> Option<&[u8; N]>;
    /// The `N` bytes at `addr`, to read and to write, if the program may
    /// write them, they lie in a row and are not code (a page that can be
    /// executed); None: `Bus::store` finds out more.
    fn at_mut<const N: usize>(&mut self, addr: u64) -> Option<&mut [u8; N]>;
    /// The bytes at `rip`, if the program may execute them and they lie in
    /// a row; None: `Bus::fetch` finds out more.
    fn code(&mut self, rip: u64) -> Option<&[u8; CODE]>;
    /// What was kept for the instruction at `rip`.
    fn cached(&self, rip: u64) -> Option<&Decoded>;
    /// Keeps the instruction decoded at `rip`, or does not.
    fn keep(&mut self, rip: u64, decoded: Decoded);
}

/// Bytes `Local::code` gives: enough for any instruction.
pub const CODE: usize = 16;

// ---- a decoded instruction --------------------------------------------------

/// What `fast` does for an instruction. The operands' names: R a register,
/// M memory, I an immediate, the destination first; the number after them
/// the operand size in bytes, N: 1 or 2 (`Decoded::wide`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// `exec`'s.
    Slow,
    AluRR4,
    AluRR8,
    AluRI4,
    AluRI8,
    AluRM4,
    AluRM8,
    AluMR4,
    AluMR8,
    AluMI4,
    AluMI8,
    AluRRN,
    AluRIN,
    AluRMN,
    AluMRN,
    AluMIN,
    MovRR4,
    MovRR8,
    MovRI4,
    MovRI8,
    /// MOV r64, imm64: read from the code.
    MovRI64,
    MovRM4,
    MovRM8,
    MovMR4,
    MovMR8,
    MovMI4,
    MovMI8,
    MovRRN,
    MovRIN,
    MovRMN,
    MovMRN,
    MovMIN,
    /// MOVZX, MOVSX, MOVSXD: `op` says from what (`Extend`).
    ExtendR,
    ExtendM,
    Lea4,
    Lea8,
    PushR,
    PushI,
    PushM,
    PopR,
    Leave,
    /// MOVS and STOS without a prefix: `op` is log2 of the size.
    Movs,
    Stos,
    Jcc,
    Jmp,
    Call,
    JmpR,
    JmpM,
    CallR,
    CallM,
    Ret,
    /// `op`: 0 INC, 1 DEC, 2 NOT, 3 NEG.
    UnaryR4,
    UnaryR8,
    UnaryM4,
    UnaryM8,
    TestRR4,
    TestRR8,
    TestRRN,
    TestRI4,
    TestRI8,
    TestRIN,
    TestMI4,
    TestMIN,
    /// `op`: ModRM.reg of group 2.
    ShiftRI4,
    ShiftRI8,
    ShiftRC4,
    ShiftRC8,
    ImulRR4,
    ImulRR8,
    ImulRM4,
    ImulRM8,
    /// IMUL r, r, imm.
    ImulRI4,
    ImulRI8,
    /// `op`: ModRM.reg of group 3 (4 MUL, 5 IMUL, 6 DIV, 7 IDIV).
    MulDivR4,
    MulDivR8,
    /// CDQ, CQO; CWDE, CDQE.
    Cdq,
    Cqo,
    Cwde,
    Cdqe,
    SetR,
    SetM,
    CmovR4,
    CmovR8,
    CmovM4,
    CmovM8,
    BtRR4,
    BtRR8,
    BtRI4,
    BtRI8,
    Bswap4,
    Bswap8,
    XchgRR4,
    XchgRR8,
    XchgMR4,
    XchgMR8,
    XaddMR4,
    XaddMR8,
    CmpxchgMR4,
    CmpxchgMR8,
    Cmpxchg16,
    Nop,
    /// XMM moves and logic: 16 bytes; A: aligned or #GP.
    MovXX,
    MovXM,
    MovXMA,
    MovMX,
    MovMXA,
    /// `op`: 0 AND, 1 ANDN, 2 OR, 3 XOR.
    LogicXX,
    /// The low 4 or 8 bytes.
    MovXM4,
    MovXM8,
    MovMX4,
    MovMX8,
    MovXR4,
    MovXR8,
    MovRX4,
    MovRX8,
    /// Scalar single precision (`single`): `op` is its.
    SingleXX,
    SingleXM,
    /// CVTSI2SS and CVTTSS2SI; `op`: 1 with 8 bytes of the register.
    SingleXR,
    SingleRX,
    /// The same in double precision (`double`), and CVTSI2SD of memory.
    #[cfg(feature = "doubles")]
    DoubleXX,
    #[cfg(feature = "doubles")]
    DoubleXM,
    #[cfg(feature = "doubles")]
    DoubleXR,
    #[cfg(feature = "doubles")]
    DoubleXI,
    #[cfg(feature = "doubles")]
    DoubleRX,
    /// Four words out of the eight of reg (0 to 3) and r/m: `value`'s
    /// octal digits, the lowest word's first.
    #[cfg(feature = "doubles")]
    Shuffle,
    /// `vector`'s: `value` is its code.
    #[cfg(feature = "doubles")]
    Vector,
    /// MOVLPS and MOVHPS from memory, MOVHPS to it.
    #[cfg(feature = "doubles")]
    MovLM,
    #[cfg(feature = "doubles")]
    MovHM,
    #[cfg(feature = "doubles")]
    MovMH,
    /// NOT of a register's low byte.
    #[cfg(feature = "doubles")]
    NotR1,
    /// `LogicXX`, `Shuffle` and `Vector` with 16 bytes of memory, aligned;
    /// what `value` is there is `Fields::code` here.
    #[cfg(feature = "doubles")]
    LogicXM,
    #[cfg(feature = "doubles")]
    ShuffleM,
    #[cfg(feature = "doubles")]
    VectorM,
    /// CVTSI2SS of memory.
    #[cfg(feature = "doubles")]
    SingleXI,
    /// MOVQ: the upper half is zero.
    #[cfg(feature = "doubles")]
    MovXX8,
}

#[cfg(feature = "doubles")]
/// `Shuffle`'s `value` for an instruction that is one.
fn shuffle(op: u8, prefix: u8, imm: u8) -> Option<i32> {
    let of = |n: u8| i32::from(imm >> (2 * n) & 3);
    let two = |a: i32, b: i32| 0o10 * (2 * a + 1) + 2 * a + 0o100 * (0o10 * (2 * b + 1) + 2 * b);
    Some(match (op, prefix) {
        // MOVSS, MOVSD: the rest stays.
        (0x10, 0xf3) => 0o3214,
        (0x10, 0xf2) => 0o3254,
        // MOVHLPS, MOVLHPS.
        (0x12, 0) => two(3, 1),
        (0x16, 0) | (0x14 | 0x6c, 0x66) => two(0, 2),
        (0x15 | 0x6d, 0x66) => two(1, 3),
        (0x14, 0) | (0x62, 0x66) => 0o5140,
        (0x15, 0) | (0x6a, 0x66) => 0o7362,
        (0x70, 0x66) => of(0) + 0o10 * of(1) + 0o100 * of(2) + 0o1000 * of(3) + 0o4444,
        (0xc6, 0) => of(0) + 0o10 * of(1) + 0o100 * of(2) + 0o1000 * of(3) + 0o4400,
        (0xc6, 0x66) => two(i32::from(imm & 1), 2 + i32::from(imm >> 1 & 1)),
        _ => return None,
    })
}

/// ExtendR's and ExtendM's `op`.
pub const ZX1: u32 = 0;
pub const ZX2: u32 = 1;
pub const SX1: u32 = 2;
pub const SX2: u32 = 3;
pub const SX4: u32 = 4;
/// To 64 bits (a zero extension's are always 0).
pub const TO8: u32 = 8;

/// `parts`' base register, beyond the sixteen.
pub const BASE_NONE: u32 = 16;
pub const BASE_RIP: u32 = 17;
pub const BASE_GS: u32 = 18;
pub const INDEX_NONE: u32 = 16;
/// `small` when the immediate does not fit: it is the instruction's last
/// four bytes.
pub const WIDE: i32 = -2048;

/// An instruction decoded for `fast`, 16 bytes.
#[derive(Clone, Copy, Debug)]
#[repr(C, align(8))]
pub struct Decoded {
    /// Bits 0-31 and 32-47 of its address.
    low: u32,
    high: u16,
    kind: Kind,
    len: u8,
    /// The displacement, or the immediate of an instruction without
    /// memory; for a RIP-relative address or a branch, bits 0-31 of where
    /// it leads (the upper half is the instruction's own).
    value: i32,
    /// From bit 0: reg (4 bits), base (5; also the r/m register), index
    /// (5), scale (2, as a shift), op (4), and a small immediate (12,
    /// signed).
    parts: u32,
}

const _: () = assert!(size_of::<Decoded>() == 16);

impl Decoded {
    /// All zeros, so that a cache can lie in .bss. It is a hit at address
    /// 0 alone, where it is right: `exec`'s.
    pub const EMPTY: Decoded =
        Decoded { low: 0, high: 0, kind: Kind::Slow, len: 0, value: 0, parts: 0 };

    #[inline(always)]
    fn address(&self) -> u64 {
        u64::from(self.high) << 32 | u64::from(self.low)
    }

    /// Its parts, for a translator (kernel/x64thumb).
    pub fn fields(&self) -> Fields {
        Fields { kind: self.kind, len: self.len, value: self.value, parts: self.parts }
    }
}

/// What `fast` needs of a `Decoded`.
#[derive(Clone, Copy, Debug)]
pub struct Fields {
    pub kind: Kind,
    /// 0: it does not decode.
    pub len: u8,
    pub value: i32,
    pub parts: u32,
}

impl Fields {
    #[inline(always)]
    pub fn reg(&self) -> usize {
        (self.parts & 15) as usize
    }
    /// The r/m operand's register.
    #[inline(always)]
    pub fn rm(&self) -> usize {
        (self.parts >> 4 & 15) as usize
    }
    #[inline(always)]
    pub fn op(&self) -> u32 {
        self.parts >> 16 & 15
    }
    /// An N operand is a word, not a byte.
    #[inline(always)]
    pub fn wide(&self) -> bool {
        self.parts >> 19 & 1 != 0
    }
    #[inline(always)]
    pub fn small(&self) -> i32 {
        self.parts as i32 >> 20
    }
    /// `ShuffleM`'s and `VectorM`'s, 12 bits.
    #[inline(always)]
    pub fn code(&self) -> u32 {
        self.parts >> 20
    }
    #[inline(always)]
    pub fn size_n(&self) -> u8 {
        if self.wide() { 2 } else { 1 }
    }
    #[inline(always)]
    pub fn mask_n(&self) -> u32 {
        if self.wide() { 0xffff } else { 0xff }
    }
}

/// `N` instructions kept by the low bits of their address: 16 bytes of RAM
/// each. `N` is a power of two, or 0 (nothing is kept).
pub struct Cache<const N: usize>([Decoded; N]);

impl<const N: usize> Default for Cache<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Cache<N> {
    pub const fn new() -> Self {
        assert!(N == 0 || N.is_power_of_two());
        Cache([Decoded::EMPTY; N])
    }

    #[inline(always)]
    fn slot(rip: u64) -> usize {
        // Pages apart, two pieces of code do not share all their slots.
        (rip as u32 ^ (rip as u32 >> 13)) as usize & N.wrapping_sub(1)
    }

    /// `Local::cached`.
    #[inline(always)]
    pub fn get(&self, rip: u64) -> Option<&Decoded> {
        if N == 0 {
            return None;
        }
        let d = &self.0[Self::slot(rip)];
        (d.low == rip as u32 && u32::from(d.high) == (rip >> 32) as u32).then_some(d)
    }

    /// `Local::keep`.
    pub fn put(&mut self, d: Decoded) {
        if N != 0 {
            self.0[Self::slot(d.address())] = d;
        }
    }

    pub fn clear(&mut self) {
        self.0.fill(Decoded::EMPTY);
    }

    /// Forgets the instructions with a byte in [addr, addr + len), which
    /// was written.
    pub fn written(&mut self, addr: u64, len: usize) {
        let end = addr.wrapping_add(len as u64);
        let over = |d: &Decoded| {
            let at = d.address();
            at < end && at + u64::from(d.len) > addr
        };
        if len >= N {
            self.0.iter_mut().filter(|d| over(d)).for_each(|d| *d = Decoded::EMPTY);
            return;
        }
        // Where one that reaches `addr` can start.
        let mut at = addr.saturating_sub(MAX_LEN as u64 - 1);
        while at < end {
            let d = &mut self.0[Self::slot(at)];
            if over(d) {
                *d = Decoded::EMPTY;
            }
            at += 1;
        }
    }
}

/// Decodes the instruction at `rip` for `fast`. What does not decode, or
/// not without a fault, is `exec`'s (and not kept: the pages that say so
/// may change without a word).
#[inline(never)]
pub fn decode_at<B: Local>(bus: &mut B, rip: u64) -> Decoded {
    let insn = if let Some(code) = bus.code(rip) {
        decode_here(code, false)
    } else {
        let mut code = [0u8; MAX_LEN];
        let (n, _) = bus.fetch(rip, &mut code);
        decode_in(&code[..n], false)
    };
    let Ok(insn) = insn else { return Decoded::EMPTY };
    let mut d = lower(&insn, rip).unwrap_or(Decoded { len: insn.len, ..Decoded::EMPTY });
    // An address beyond 48 bits has no place in a `Decoded`.
    if let Ok(high) = u16::try_from(rip >> 32) {
        d.low = rip as u32;
        d.high = high;
        bus.keep(rip, d);
    }
    d
}

/// `i`, at `rip`, for `fast`, or None when `fast` does not know it.
fn lower(i: &Insn, rip: u64) -> Option<Decoded> {
    use Kind::*;
    let size = i.osize();
    let rex = i.rex != 0;
    let mem = i.mem.is_some();
    let low = i.op & 1 == 0;
    // 4 or 8 bytes by `size`; None for 2.
    let by = |four: Kind, eight: Kind| match size {
        4 => Some(four),
        8 => Some(eight),
        _ => None,
    };
    // 1 or 2 bytes, or as `by`.
    let nby = |n: Kind, four, eight| if low || size == 2 { Some(n) } else { by(four, eight) };
    let wide = if low { 0 } else { 8 }; // `Decoded::wide`
    // AH, CH, DH and BH are `exec`'s.
    let high = |r: u8| low && !rex && (4..8).contains(&r);
    let rr = high(i.reg()) || !mem && high(i.rm());
    let ri = !mem && high(i.rm());

    let imm = i.imm as i32;
    let fits = i64::from(imm) == i.imm as i64;
    // The operands: reg, op, and where the immediate goes.
    let kind;
    let (mut reg, mut rm, mut op, mut value) = (u32::from(i.reg()), u32::from(i.rm()), 0u32, 0i32);
    let mut lockable = false;
    // `Fields::code`, of what has one and memory.
    #[cfg_attr(not(feature = "doubles"), allow(unused_mut))]
    let mut code: Option<i32> = None;
    match i.map {
        Map::Primary => match i.op {
            0x00..=0x3f if i.op & 7 < 6 => {
                op = u32::from(i.op >> 3);
                match i.op & 7 {
                    0 | 1 if rr => return None,
                    0 | 1 if mem => {
                        kind = nby(AluMRN, AluMR4, AluMR8)?;
                        lockable = op != 7;
                    }
                    0 | 1 => kind = nby(AluRRN, AluRR4, AluRR8)?,
                    2 | 3 if rr => return None,
                    2 | 3 if mem => kind = nby(AluRMN, AluRM4, AluRM8)?,
                    2 | 3 => {
                        kind = nby(AluRRN, AluRR4, AluRR8)?;
                        (reg, rm) = (rm, reg);
                    }
                    _ => {
                        kind = nby(AluRIN, AluRI4, AluRI8)?;
                        rm = 0;
                        value = imm;
                    }
                }
                if matches!(kind, AluMRN | AluRRN | AluRMN | AluRIN) {
                    op |= wide;
                }
            }
            0x50..=0x57 if i.osize64() == 8 => (kind, rm) = (PushR, i.op_reg().into()),
            0x58..=0x5f if i.osize64() == 8 => (kind, rm) = (PopR, i.op_reg().into()),
            0x63 if size != 2 => {
                kind = if mem { ExtendM } else { ExtendR };
                op = if size == 8 { SX4 | TO8 } else { SX4 };
            }
            0x68 | 0x6a if i.osize64() == 8 => (kind, value) = (PushI, imm),
            0x69 | 0x6b if !mem => (kind, value) = (by(ImulRI4, ImulRI8)?, imm),
            0x70..=0x7f => (kind, op, value) = (Jcc, u32::from(i.op & 15), imm),
            0x80 | 0x81 | 0x83 if !ri => {
                op = i.ext().into();
                if mem {
                    kind = nby(AluMIN, AluMI4, AluMI8)?;
                    lockable = op != 7;
                } else {
                    kind = nby(AluRIN, AluRI4, AluRI8)?;
                    value = imm;
                }
                if matches!(kind, AluRIN | AluMIN) {
                    op |= wide;
                }
            }
            0x84 | 0x85 if !mem && !rr => {
                kind = nby(TestRRN, TestRR4, TestRR8)?;
                op = wide;
            }
            0x87 if mem => {
                kind = by(XchgMR4, XchgMR8)?;
                lockable = true;
            }
            0x87 => kind = by(XchgRR4, XchgRR8)?,
            0x88 | 0x89 if !rr => {
                kind = match mem {
                    true => nby(MovMRN, MovMR4, MovMR8)?,
                    false => nby(MovRRN, MovRR4, MovRR8)?,
                };
                op = wide;
            }
            0x8a | 0x8b if !rr => {
                if mem {
                    kind = nby(MovRMN, MovRM4, MovRM8)?;
                } else {
                    kind = nby(MovRRN, MovRR4, MovRR8)?;
                    (reg, rm) = (rm, reg);
                }
                op = wide;
            }
            0x8d if mem => kind = by(Lea4, Lea8)?,
            0x90 if i.rex & 1 == 0 => kind = Nop,
            0x90..=0x97 => (kind, reg, rm) = (by(XchgRR4, XchgRR8)?, 0, i.op_reg().into()),
            0x98 => kind = by(Cwde, Cdqe)?,
            0x99 => kind = by(Cdq, Cqo)?,
            0xa4 | 0xa5 | 0xaa | 0xab
                if i.rep == 0 && i.seg == Seg::None && i.pfx & ADDRSIZE == 0 =>
            {
                kind = if i.op < 0xaa { Movs } else { Stos };
                op = if low { 0 } else { size.ilog2() };
            }
            0xa8 | 0xa9 => {
                (kind, rm, op, value) = (nby(TestRIN, TestRI4, TestRI8)?, 0, wide, imm);
            }
            0xb0..=0xb7 if rex || i.op_reg() < 4 => {
                (kind, rm, value) = (MovRIN, i.op_reg().into(), imm);
            }
            0xb8..=0xbf => {
                rm = i.op_reg().into();
                value = imm;
                kind = if fits || size == 4 { by(MovRI4, MovRI8)? } else { MovRI64 };
            }
            0xc0 | 0xc1 | 0xd0..=0xd3 if !low && !mem && !matches!(i.ext(), 2 | 3) => {
                op = i.ext().into();
                kind = if i.op == 0xd3 { by(ShiftRC4, ShiftRC8)? } else { by(ShiftRI4, ShiftRI8)? };
                value = if i.op == 0xc1 { imm } else { 1 };
            }
            0xc3 if i.osize64() == 8 => kind = Ret,
            0xc6 | 0xc7 if i.ext() == 0 && !ri => {
                op = wide;
                if mem {
                    kind = nby(MovMIN, MovMI4, MovMI8)?;
                } else {
                    kind = nby(MovRIN, MovRI4, MovRI8)?;
                    value = imm;
                }
            }
            0xc9 if i.osize64() == 8 => kind = Leave,
            0xe8 => (kind, value) = (Call, imm),
            0xe9 | 0xeb => (kind, value) = (Jmp, imm),
            0xf6 | 0xf7 if !ri => {
                let ext = i.ext();
                match ext {
                    0 | 1 if mem => {
                        // A byte's or a word's; TEST m64, imm is `exec`'s.
                        kind = nby(TestMIN, TestMI4, Slow)?;
                        op = wide;
                    }
                    0 | 1 => {
                        (kind, op, value) = (nby(TestRIN, TestRI4, TestRI8)?, wide, imm);
                    }
                    #[cfg(feature = "doubles")]
                    2 if low && !mem => kind = NotR1,
                    _ if low => return None,
                    2 | 3 => {
                        op = ext.into();
                        kind = if mem { by(UnaryM4, UnaryM8)? } else { by(UnaryR4, UnaryR8)? };
                        lockable = mem;
                    }
                    _ if mem => return None,
                    _ => (kind, op) = (by(MulDivR4, MulDivR8)?, ext.into()),
                }
            }
            0xff => match i.ext() {
                e @ (0 | 1) => {
                    op = e.into();
                    kind = if mem { by(UnaryM4, UnaryM8)? } else { by(UnaryR4, UnaryR8)? };
                    lockable = mem;
                }
                2 => kind = if mem { CallM } else { CallR },
                4 => kind = if mem { JmpM } else { JmpR },
                6 if i.osize64() == 8 => kind = if mem { PushM } else { PushR },
                _ => return None,
            },
            _ => return None,
        },
        Map::M0F => {
            let column = match i.rep {
                0 if i.pfx & OPSIZE != 0 => 0x66,
                rep => rep,
            };
            match (i.op, column) {
                (0x18..=0x1f, _) => kind = Nop,
                (0x40..=0x4f, _) => {
                    op = u32::from(i.op & 15);
                    kind = if mem { by(CmovM4, CmovM8)? } else { by(CmovR4, CmovR8)? };
                }
                (0x80..=0x8f, _) => (kind, op, value) = (Jcc, u32::from(i.op & 15), imm),
                (0x90..=0x9f, _) if mem || rex || i.rm() < 4 => {
                    op = u32::from(i.op & 15);
                    kind = if mem { SetM } else { SetR };
                }
                (0xa3, _) if !mem => kind = by(BtRR4, BtRR8)?,
                (0xba, _) if !mem && i.ext() == 4 => {
                    (kind, value) = (by(BtRI4, BtRI8)?, imm);
                }
                (0xaf, _) if mem => kind = by(ImulRM4, ImulRM8)?,
                (0xaf, _) => kind = by(ImulRR4, ImulRR8)?,
                (0xb1, _) if mem => {
                    kind = by(CmpxchgMR4, CmpxchgMR8)?;
                    lockable = true;
                }
                (0xc1, _) if mem => {
                    kind = by(XaddMR4, XaddMR8)?;
                    lockable = true;
                }
                (0xc7, _) if mem && i.ext() == 1 && i.rex_w() => {
                    kind = Cmpxchg16;
                    lockable = true;
                }
                (0xb6 | 0xb7 | 0xbe | 0xbf, _) if size != 2 && (mem || !ri) => {
                    kind = if mem { ExtendM } else { ExtendR };
                    op = match i.op {
                        0xb6 => ZX1,
                        0xb7 => ZX2,
                        0xbe => SX1,
                        _ => SX2,
                    };
                    if op >= SX1 && size == 8 {
                        op |= TO8;
                    }
                }
                (0xc8..=0xcf, _) => {
                    rm = i.op_reg().into();
                    kind = if i.rex_w() { Bswap8 } else { Bswap4 };
                }
                (0x10 | 0x28, 0 | 0x66) | (0x6f, 0x66 | 0xf3) => {
                    kind = match (mem, i.op == 0x28 || i.op == 0x6f && column == 0x66) {
                        (false, _) => MovXX,
                        (true, false) => MovXM,
                        (true, true) => MovXMA,
                    };
                }
                (0x11 | 0x29, 0 | 0x66) | (0x7f, 0x66 | 0xf3) => {
                    kind = match (mem, i.op == 0x29 || i.op == 0x7f && column == 0x66) {
                        (false, _) => MovXX,
                        (true, false) => MovMX,
                        (true, true) => MovMXA,
                    };
                    if !mem {
                        (reg, rm) = (rm, reg);
                    }
                }
                (0x10, 0xf3) if mem => kind = MovXM4,
                (0x10, 0xf2) | (0x7e, 0xf3) if mem => kind = MovXM8,
                (0x11, 0xf3) if mem => kind = MovMX4,
                (0x11, 0xf2) if mem => kind = MovMX8,
                (0x6e, 0x66) => {
                    kind = match (mem, i.rex_w()) {
                        (true, false) => MovXM4,
                        (true, true) => MovXM8,
                        (false, false) => MovXR4,
                        (false, true) => MovXR8,
                    };
                }
                (0x7e, 0x66) => {
                    kind = match (mem, i.rex_w()) {
                        (true, false) => MovMX4,
                        (true, true) => MovMX8,
                        (false, false) => MovRX4,
                        (false, true) => MovRX8,
                    };
                }
                #[cfg(feature = "doubles")]
                (0x7e, 0xf3) => kind = MovXX8,
                #[cfg(feature = "doubles")]
                (0x54..=0x57, 0 | 0x66) if mem => {
                    (kind, op, code) = (LogicXM, u32::from(i.op & 3), Some(0));
                }
                (0x54..=0x57, 0 | 0x66) if !mem => {
                    (kind, op) = (LogicXX, u32::from(i.op & 3));
                }
                (0x58 | 0x59 | 0x5c..=0x5f, 0xf3) | (0x2e | 0x2f, 0) => {
                    kind = if mem { SingleXM } else { SingleXX };
                    op = match i.op {
                        0x58 => single::ADD,
                        0x59 => single::MUL,
                        0x5c => single::SUB,
                        0x5d => single::MIN,
                        0x5e => single::DIV,
                        0x5f => single::MAX,
                        _ => single::COMPARE,
                    };
                }
                #[cfg(feature = "doubles")]
                (0x51 | 0x58 | 0x59 | 0x5c..=0x5f, 0xf2) | (0x2e | 0x2f, 0x66) => {
                    kind = if mem { DoubleXM } else { DoubleXX };
                    op = match i.op {
                        0x51 => double::SQRT,
                        0x58 => double::ADD,
                        0x59 => double::MUL,
                        0x5c => double::SUB,
                        0x5d => double::MIN,
                        0x5e => double::DIV,
                        0x5f => double::MAX,
                        _ => double::COMPARE,
                    };
                }
                #[cfg(feature = "doubles")]
                (0x2a, 0xf2) => {
                    (kind, op) = (if mem { DoubleXI } else { DoubleXR }, i.rex_w().into());
                }
                #[cfg(feature = "doubles")]
                (0x2c, 0xf2) if !mem => (kind, op) = (DoubleRX, i.rex_w().into()),
                #[cfg(feature = "doubles")]
                (0x10 | 0x12 | 0x14..=0x16 | 0x62 | 0x6a | 0x6c | 0x6d | 0x70 | 0xc6, _)
                    if !mem =>
                {
                    kind = Shuffle;
                    value = shuffle(i.op, column, i.imm as u8)?;
                }
                #[cfg(feature = "doubles")]
                (0x14 | 0x15 | 0x62 | 0x6a | 0x6c | 0x6d | 0x70 | 0xc6, _) => {
                    (kind, code) = (ShuffleM, Some(shuffle(i.op, column, i.imm as u8)?));
                }
                #[cfg(feature = "doubles")]
                (0x12, 0 | 0x66) => kind = MovLM,
                #[cfg(feature = "doubles")]
                (0x16, 0 | 0x66) => kind = MovHM,
                #[cfg(feature = "doubles")]
                (0x13, 0 | 0x66) if mem => kind = MovMX8,
                #[cfg(feature = "doubles")]
                (0x17, 0 | 0x66) if mem => kind = MovMH,
                #[cfg(feature = "doubles")]
                (0x2a, 0xf3) if mem => (kind, op) = (SingleXI, i.rex_w().into()),
                (0x2a, 0xf3) if !mem => (kind, op) = (SingleXR, i.rex_w().into()),
                (0x2c, 0xf3) if !mem => (kind, op) = (SingleRX, i.rex_w().into()),
                (0xdb, 0x66) if !mem => (kind, op) = (LogicXX, 0),
                (0xdf, 0x66) if !mem => (kind, op) = (LogicXX, 1),
                (0xeb, 0x66) if !mem => (kind, op) = (LogicXX, 2),
                (0xef, 0x66) if !mem => (kind, op) = (LogicXX, 3),
                #[cfg(feature = "doubles")]
                (code, _) if !mem => {
                    kind = Vector;
                    value = vector::code(code, column, i.ext(), i.imm as u8)? as i32;
                    if matches!(code, 0x72 | 0x73) {
                        reg = rm; // ModRM.reg is the operation's
                    }
                }
                #[cfg(feature = "doubles")]
                (op, _) => {
                    (kind, code) = (VectorM, Some(vector::whole(op, column)? as i32));
                }
                #[cfg(not(feature = "doubles"))]
                _ => return None,
            }
        }
        _ => return None,
    }
    if kind == Slow || i.pfx & LOCK != 0 && !lockable {
        return None;
    }

    // `fast` has the upper half of rip change with an indirect jump alone.
    let next = rip.wrapping_add(i.len.into());
    let near = |to: u64| (to >> 32 == rip >> 32).then_some(to as i32);
    near(next)?;
    if matches!(kind, Jcc | Jmp | Call) {
        value = near(next.wrapping_add(i.imm))?;
    }

    // Memory: its displacement takes the immediate's place, which goes to
    // the 12 bits left, or stays in the code.
    let (mut base, mut index, mut scale, mut small) = (rm, INDEX_NONE, 0, 0);
    if let Some(m) = i.mem
        && kind != Nop
    {
        if i.pfx & ADDRSIZE != 0 {
            return None;
        }
        base = match m.base {
            NONE => BASE_NONE,
            RIP => BASE_RIP,
            r => r.into(),
        };
        match i.seg {
            Seg::None => {}
            _ if matches!(kind, Lea4 | Lea8) => {} // the offset alone
            Seg::Gs if base == BASE_NONE => base = BASE_GS,
            _ => return None,
        }
        if m.index != NONE {
            index = m.index.into();
            scale = m.scale.trailing_zeros();
        }
        value = m.disp;
        if base == BASE_RIP {
            value = near(next.wrapping_add(i64::from(m.disp) as u64))?;
        }
        small = if let Some(code) = code {
            code
        } else if i.imm as i64 > i64::from(WIDE) && (i.imm as i64) < 2048 {
            imm
        } else if matches!(kind, AluMI4 | AluMI8 | MovMI4 | MovMI8 | TestMI4) {
            WIDE
        } else {
            return None;
        };
    }
    let parts = reg | base << 4 | index << 9 | scale << 14 | op << 16 | (small as u32) << 20;
    Some(Decoded { kind, len: i.len, value, parts, ..Decoded::EMPTY })
}

// ---- execution ----------------------------------------------------------------

/// `run` for a platform whose memory is its own.
pub fn run_local<B: Local>(c: &mut Cpu, bus: &mut B, budget: u64) -> Exit {
    let mut left = budget;
    while left > 0 {
        if c.cs != CS64 || c.flags.bits & TF != 0 {
            return run(c, bus, left);
        }
        let turn = left.min(u64::from(u32::MAX)) as u32;
        let rest = fast(c, bus, turn);
        c.stats.retired += u64::from(turn - rest);
        left -= u64::from(turn - rest);
        if rest == 0 {
            continue;
        }
        match step_counted(c, &mut Linear { bus, m32: false }) {
            Ok(n) => left = left.saturating_sub(n),
            Err(e) => return e,
        }
        if c.cs != CS64 {
            break;
        }
    }
    Exit::Budget
}

/// The address of `d`'s memory operand.
#[inline(always)]
fn ea(c: &Cpu, d: &Fields, high: u32) -> u64 {
    let base = d.parts >> 4 & 31;
    if base == BASE_RIP {
        return join(high, d.value as u32);
    }
    let mut a = i64::from(d.value) as u64;
    if base < 16 {
        a = a.wrapping_add(c.gpr[base as usize]);
    } else if base == BASE_GS {
        a = a.wrapping_add(c.gs_base);
    }
    let index = d.parts >> 9 & 31;
    if index < 16 {
        a = a.wrapping_add(c.gpr[index as usize] << (d.parts >> 14 & 3));
    }
    a
}

/// The status flags of `res`, up to 4 bytes long, with CF and OF.
#[inline(always)]
fn put(f: &mut Flags, size: u8, res: u64, cf: bool, of: bool) {
    if !cf && !of {
        // AND's: the same three, and the others clear.
        f.op = Op::Logic;
        f.size = size;
        f.res = res;
        return;
    }
    let sign = if size == 8 { (res >> 32) as u32 } else { res as u32 } >> 31;
    let zero = u64::from(res == 0);
    let bits = zero << 6 | u64::from(sign) << 7 | parity(res) | if cf { CF } else { 0 };
    f.op = Op::Bits;
    f.bits = f.bits & !STATUS | bits | if of { OF } else { 0 };
}

/// CF and OF alone changed.
#[inline(always)]
fn put_cf_of(f: &mut Flags, cf: bool, of: bool) {
    f.put_status(CF | OF, if cf { CF } else { 0 } | if of { OF } else { 0 });
}

/// ADD, OR, ADC, SBB, AND, SUB, XOR, CMP of up to 4 bytes (`m` their mask),
/// and its flags.
#[inline(always)]
fn alu4(f: &mut Flags, op: u32, size: u8, m: u32, a: u32, b: u32) -> u32 {
    let (kind, res) = match op & 7 {
        0 => (Op::Add, a.wrapping_add(b) & m),
        1 => (Op::Logic, a | b),
        2 | 3 => {
            let carry = f.cf();
            f.carry = carry.into();
            if op & 1 == 0 {
                (Op::Adc, a.wrapping_add(b).wrapping_add(carry.into()) & m)
            } else {
                (Op::Sbb, a.wrapping_sub(b).wrapping_sub(carry.into()) & m)
            }
        }
        4 => (Op::Logic, a & b),
        6 => (Op::Logic, a ^ b),
        _ => (Op::Sub, a.wrapping_sub(b) & m),
    };
    f.op = kind;
    f.size = size;
    f.a = a.into();
    f.b = b.into();
    f.res = res.into();
    res
}

/// The same for 8 bytes.
#[inline(always)]
fn alu8(f: &mut Flags, op: u32, a: u64, b: u64) -> u64 {
    let (kind, res) = match op & 7 {
        0 => (Op::Add, a.wrapping_add(b)),
        1 => (Op::Logic, a | b),
        2 | 3 => {
            let carry = f.cf();
            f.carry = carry.into();
            if op & 1 == 0 {
                (Op::Adc, a.wrapping_add(b).wrapping_add(carry.into()))
            } else {
                (Op::Sbb, a.wrapping_sub(b).wrapping_sub(carry.into()))
            }
        }
        4 => (Op::Logic, a & b),
        6 => (Op::Logic, a ^ b),
        _ => (Op::Sub, a.wrapping_sub(b)),
    };
    f.op = kind;
    f.size = 8;
    f.a = a;
    f.b = b;
    f.res = res;
    res
}

/// INC, DEC, NOT, NEG.
#[inline(always)]
fn unary4(f: &mut Flags, op: u32, a: u32) -> u32 {
    if op == 2 {
        return !a;
    }
    if op == 3 {
        return alu4(f, 5, 4, u32::MAX, 0, a);
    }
    let carry = f.cf();
    let (kind, res) =
        if op == 0 { (Op::Inc, a.wrapping_add(1)) } else { (Op::Dec, a.wrapping_sub(1)) };
    f.set_carry(kind, 4, a.into(), 1, res.into(), carry);
    res
}

#[inline(always)]
fn unary8(f: &mut Flags, op: u32, a: u64) -> u64 {
    if op == 2 {
        return !a;
    }
    if op == 3 {
        return alu8(f, 5, 0, a);
    }
    let carry = f.cf();
    let (kind, res) =
        if op == 0 { (Op::Inc, a.wrapping_add(1)) } else { (Op::Dec, a.wrapping_sub(1)) };
    f.set_carry(kind, 8, a, 1, res, carry);
    res
}

/// Group 2 without RCL and RCR; `n` is not 0 and below the width.
#[inline(always)]
fn shift4(f: &mut Flags, op: u32, a: u32, n: u32) -> u32 {
    let top = |v: u32| v >> 31 != 0;
    match op {
        0 => {
            let res = a.rotate_left(n);
            put_cf_of(f, res & 1 != 0, top(res) != (res & 1 != 0));
            res
        }
        1 => {
            let res = a.rotate_right(n);
            put_cf_of(f, top(res), top(res) != top(res << 1));
            res
        }
        5 => {
            let res = a >> n;
            put(f, 4, res.into(), a >> (n - 1) & 1 != 0, top(a));
            res
        }
        7 => {
            let res = (a as i32 >> n) as u32;
            let cf = a >> (n - 1) & 1 != 0;
            // `put` takes bit 31 for the sign either way.
            put(f, 4, res.into(), cf, false);
            res
        }
        _ => {
            let res = a << n;
            let cf = a >> (32 - n) & 1 != 0;
            put(f, 4, res.into(), cf, top(res) != cf);
            res
        }
    }
}

#[inline(always)]
fn shift8(f: &mut Flags, op: u32, a: u64, n: u32) -> u64 {
    let top = |v: u64| (v >> 32) as u32 >> 31 != 0;
    match op {
        0 => {
            let res = a.rotate_left(n);
            put_cf_of(f, res & 1 != 0, top(res) != (res & 1 != 0));
            res
        }
        1 => {
            let res = a.rotate_right(n);
            put_cf_of(f, top(res), top(res) != top(res << 1));
            res
        }
        5 => {
            let last = a >> (n - 1);
            put(f, 8, last >> 1, last & 1 != 0, top(a));
            last >> 1
        }
        7 => {
            let last = a as i64 >> (n - 1);
            put(f, 8, (last >> 1) as u64, last & 1 != 0, false);
            (last >> 1) as u64
        }
        _ => {
            let last = a << (n - 1);
            let res = last << 1;
            put(f, 8, res, top(last), top(res) != top(last));
            res
        }
    }
}

/// IMUL's truncated product and its flags.
#[inline(always)]
fn imul4(f: &mut Flags, a: u32, b: u32) -> u32 {
    let full = i64::from(a as i32) * i64::from(b as i32);
    let over = i64::from(full as i32) != full;
    put(f, 4, (full as u32).into(), over, over);
    full as u32
}

#[inline(always)]
fn imul8(f: &mut Flags, a: u64, b: u64) -> u64 {
    let (sa, sb) = (a as i64, b as i64);
    let (res, over) = if i64::from(sa as i32) == sa && i64::from(sb as i32) == sb {
        (i64::from(sa as i32) * i64::from(sb as i32), false)
    } else {
        sa.overflowing_mul(sb)
    };
    put(f, 8, res as u64, over, over);
    res as u64
}

/// MUL, IMUL, DIV, IDIV of rDX:rAX; false: `exec`'s (a #DE, or a dividend
/// that needs more than 64 bits).
#[inline(never)]
fn mul_div(c: &mut Cpu, op: u32, wide: bool, src: u64) -> bool {
    let (lo, hi) = (c.gpr[RAX], c.gpr[RDX]);
    let (rax, rdx) = match (op, wide) {
        (4, true) => {
            let full = u128::from(lo) * u128::from(src);
            let high = (full >> 64) as u64;
            put(&mut c.flags, 8, full as u64, high != 0, high != 0);
            (full as u64, high)
        }
        (4, false) => {
            let full = u64::from(lo as u32) * u64::from(src as u32);
            let high = full >> 32;
            put(&mut c.flags, 4, u64::from(full as u32), high != 0, high != 0);
            (u64::from(full as u32), high)
        }
        (5, true) => {
            let full = i128::from(lo as i64) * i128::from(src as i64);
            let over = i128::from(full as i64) != full;
            put(&mut c.flags, 8, full as u64, over, over);
            (full as u64, (full >> 64) as u64)
        }
        (5, false) => {
            let full = i64::from(lo as i32) * i64::from(src as i32);
            let over = i64::from(full as i32) != full;
            put(&mut c.flags, 4, u64::from(full as u32), over, over);
            (u64::from(full as u32), full as u64 >> 32)
        }
        (6, true) if hi == 0 && src != 0 => (lo / src, lo % src),
        (6, false) if (hi as u32) < src as u32 => {
            let (n, by) = (hi << 32 | u64::from(lo as u32), u64::from(src as u32));
            (n / by, n % by)
        }
        (7, true) if hi == (lo as i64 >> 63) as u64 => {
            let (n, by) = (lo as i64, src as i64);
            let (Some(q), Some(r)) = (n.checked_div(by), n.checked_rem(by)) else { return false };
            (q as u64, r as u64)
        }
        (7, false) => {
            let (n, by) = ((hi << 32 | u64::from(lo as u32)) as i64, i64::from(src as i32));
            let (Some(q), Some(r)) = (n.checked_div(by), n.checked_rem(by)) else { return false };
            if i64::from(q as i32) != q {
                return false;
            }
            (u64::from(q as u32), u64::from(r as u32))
        }
        _ => return false,
    };
    c.gpr[RAX] = rax;
    c.gpr[RDX] = rdx;
    true
}

/// What `fast` and `rare` say of the operands of the instruction `$i`:
/// `$none` (it is `exec`'s) when their memory is not at hand. `$d` is `$`,
/// for the macros it makes.
macro_rules! operands {
    ($d:tt $c:ident $bus:ident $i:ident $high:ident ($none:expr)) => {
        /// The value, or the instruction is `exec`'s.
        macro_rules! get {
            ($dv:expr) => {
                match $dv {
                    Some(v) => v,
                    None => $none,
                }
            };
        }
        macro_rules! at {
            () => {
                ea($c, &$i, $high)
            };
        }
        macro_rules! load {
            ($dt:ty) => {{
                let a = at!();
                load!($dt, a)
            }};
            ($dt:ty, $da:expr) => {
                <$dt>::from_le_bytes(*get!($bus.at::<{ size_of::<$dt>() }>($da)))
            };
        }
        macro_rules! place {
            ($dt:ty) => {{
                let a = at!();
                get!($bus.at_mut::<{ size_of::<$dt>() }>(a))
            }};
        }
        macro_rules! store {
            ($dt:ty, $dv:expr) => {{
                let v: $dt = $dv;
                *place!($dt) = v.to_le_bytes();
            }};
        }
        /// A value of 1 or 2 bytes.
        macro_rules! load_n {
            () => {
                if $i.wide() { u32::from(load!(u16)) } else { u32::from(load!(u8)) }
            };
        }
        /// Memory of type `$dt` through `$df`.
        macro_rules! modify {
            ($dt:ty, |$dv:ident| $df:expr) => {{
                let p = place!($dt);
                let $dv = <$dt>::from_le_bytes(*p);
                *p = <$dt>::to_le_bytes($df);
            }};
        }
        macro_rules! gpr {
            ($dr:expr) => {
                $c.gpr[$dr]
            };
        }
    };
}

/// Up to `left` instructions from `c.rip` on, all of them retired: how many
/// of `left` are not done. It stops before the first one that is `exec`'s.
#[allow(clippy::too_many_lines)]
fn fast<B: Local>(c: &mut Cpu, bus: &mut B, mut left: u32) -> u32 {
    use Kind::*;
    // In halves: an indirect jump alone changes the upper one (`lower`).
    let mut high = (c.rip >> 32) as u32;
    let mut rip = c.rip as u32;
    while left > 0 {
        // Field by field: each then has a register, where a copy of the
        // whole has a place on the stack.
        let new;
        let d = match bus.cached(join(high, rip)) {
            Some(d) => d,
            None => {
                new = decode_at(bus, join(high, rip));
                &new
            }
        };
        let d = Fields { kind: d.kind, len: d.len, value: d.value, parts: d.parts };
        let next = rip.wrapping_add(d.len.into());
        let target = d.value as u32;

        operands!($ c bus d high (break));
        /// The immediate beside a memory operand.
        macro_rules! imm {
            () => {
                match d.small() {
                    WIDE => load!(u32, join(high, next.wrapping_sub(4))) as i32,
                    small => small,
                }
            };
        }
        macro_rules! push {
            ($v:expr) => {{
                let v: u64 = $v;
                let sp = gpr!(RSP).wrapping_sub(8);
                *get!(bus.at_mut::<8>(sp)) = v.to_le_bytes();
                gpr!(RSP) = sp;
            }};
        }
        macro_rules! jump {
            ($to:expr) => {{
                let to: u64 = $to;
                c.note_branch(to);
                high = (to >> 32) as u32;
                to as u32
            }};
        }

        rip = match d.kind {
            AluRR4 => {
                let r = alu4(
                    &mut c.flags,
                    d.op(),
                    4,
                    u32::MAX,
                    gpr!(d.rm()) as u32,
                    gpr!(d.reg()) as u32,
                );
                if d.op() != 7 {
                    gpr!(d.rm()) = r.into();
                }
                next
            }
            AluRR8 => {
                let r = alu8(&mut c.flags, d.op(), gpr!(d.rm()), gpr!(d.reg()));
                if d.op() != 7 {
                    gpr!(d.rm()) = r;
                }
                next
            }
            AluRI4 => {
                let r =
                    alu4(&mut c.flags, d.op(), 4, u32::MAX, gpr!(d.rm()) as u32, d.value as u32);
                if d.op() != 7 {
                    gpr!(d.rm()) = r.into();
                }
                next
            }
            AluRI8 => {
                let r = alu8(&mut c.flags, d.op(), gpr!(d.rm()), i64::from(d.value) as u64);
                if d.op() != 7 {
                    gpr!(d.rm()) = r;
                }
                next
            }
            AluRM4 => {
                let b = load!(u32);
                let r = alu4(&mut c.flags, d.op(), 4, u32::MAX, gpr!(d.reg()) as u32, b);
                if d.op() != 7 {
                    gpr!(d.reg()) = r.into();
                }
                next
            }
            AluRM8 => {
                let b = load!(u64);
                let r = alu8(&mut c.flags, d.op(), gpr!(d.reg()), b);
                if d.op() != 7 {
                    gpr!(d.reg()) = r;
                }
                next
            }
            AluMR4 => {
                let b = gpr!(d.reg()) as u32;
                if d.op() == 7 {
                    let a = load!(u32);
                    alu4(&mut c.flags, 7, 4, u32::MAX, a, b);
                } else {
                    modify!(u32, |a| alu4(&mut c.flags, d.op(), 4, u32::MAX, a, b));
                }
                next
            }
            AluMI4 => {
                let b = imm!() as u32;
                if d.op() == 7 {
                    let a = load!(u32);
                    alu4(&mut c.flags, 7, 4, u32::MAX, a, b);
                } else {
                    modify!(u32, |a| alu4(&mut c.flags, d.op(), 4, u32::MAX, a, b));
                }
                next
            }
            AluMR8 => {
                let b = gpr!(d.reg());
                if d.op() == 7 {
                    let a = load!(u64);
                    alu8(&mut c.flags, 7, a, b);
                } else {
                    modify!(u64, |a| alu8(&mut c.flags, d.op(), a, b));
                }
                next
            }
            AluMI8 => {
                let b = i64::from(imm!()) as u64;
                if d.op() == 7 {
                    let a = load!(u64);
                    alu8(&mut c.flags, 7, a, b);
                } else {
                    modify!(u64, |a| alu8(&mut c.flags, d.op(), a, b));
                }
                next
            }
            AluMRN | AluMIN => {
                let b = if d.kind == AluMRN { gpr!(d.reg()) as u32 } else { d.small() as u32 };
                let b = b & d.mask_n();
                if d.op() & 7 == 7 {
                    let a = load_n!();
                    alu4(&mut c.flags, 7, d.size_n(), d.mask_n(), a, b);
                } else if d.wide() {
                    modify!(u16, |a| alu4(&mut c.flags, d.op(), 2, 0xffff, a.into(), b) as u16);
                } else {
                    modify!(u8, |a| alu4(&mut c.flags, d.op(), 1, 0xff, a.into(), b) as u8);
                }
                next
            }
            MovRR4 => {
                gpr!(d.rm()) = u64::from(gpr!(d.reg()) as u32);
                next
            }
            MovRR8 => {
                gpr!(d.rm()) = gpr!(d.reg());
                next
            }
            MovRI4 => {
                gpr!(d.rm()) = u64::from(d.value as u32);
                next
            }
            MovRI8 => {
                gpr!(d.rm()) = i64::from(d.value) as u64;
                next
            }
            MovRI64 => {
                gpr!(d.rm()) = load!(u64, join(high, next.wrapping_sub(8)));
                next
            }
            MovRM4 => {
                gpr!(d.reg()) = u64::from(load!(u32));
                next
            }
            MovRM8 => {
                gpr!(d.reg()) = load!(u64);
                next
            }
            MovMR4 => {
                store!(u32, gpr!(d.reg()) as u32);
                next
            }
            MovMR8 => {
                store!(u64, gpr!(d.reg()));
                next
            }
            MovMI4 => {
                store!(u32, imm!() as u32);
                next
            }
            MovMI8 => {
                store!(u64, i64::from(imm!()) as u64);
                next
            }
            MovMRN | MovMIN => {
                let v = if d.kind == MovMRN { gpr!(d.reg()) as u32 } else { d.small() as u32 };
                if d.wide() {
                    store!(u16, v as u16);
                } else {
                    store!(u8, v as u8);
                }
                next
            }
            ExtendR | ExtendM => {
                let v = if d.kind == ExtendR {
                    gpr!(d.rm()) as u32
                } else {
                    match d.op() & 7 {
                        ZX1 | SX1 => load!(u8).into(),
                        SX4 => load!(u32),
                        _ => load!(u16).into(),
                    }
                };
                let v = match d.op() & 7 {
                    ZX1 => u32::from(v as u8),
                    ZX2 => u32::from(v as u16),
                    SX1 => v as i8 as u32,
                    SX2 => v as i16 as u32,
                    _ => v,
                };
                gpr!(d.reg()) =
                    if d.op() & TO8 != 0 { i64::from(v as i32) as u64 } else { v.into() };
                next
            }
            Lea4 => {
                gpr!(d.reg()) = u64::from(at!() as u32);
                next
            }
            Lea8 => {
                gpr!(d.reg()) = at!();
                next
            }
            PushR => {
                push!(gpr!(d.rm()));
                next
            }
            PushI => {
                push!(i64::from(d.value) as u64);
                next
            }
            PushM => {
                push!(load!(u64));
                next
            }
            Call => {
                push!(join(high, next));
                c.note_branch(join(high, target));
                target
            }
            CallR => {
                let to = gpr!(d.rm());
                push!(join(high, next));
                jump!(to)
            }
            CallM => {
                let to = load!(u64);
                push!(join(high, next));
                jump!(to)
            }
            PopR => {
                let v = load!(u64, gpr!(RSP));
                gpr!(RSP) = gpr!(RSP).wrapping_add(8);
                gpr!(d.rm()) = v;
                next
            }
            Ret => {
                let to = load!(u64, gpr!(RSP));
                gpr!(RSP) = gpr!(RSP).wrapping_add(8);
                jump!(to)
            }
            Jcc => {
                // E and NE, the commonest, are the shortest.
                let taken = if d.op() >> 1 == 2 {
                    c.flags.zf() == (d.op() & 1 == 0)
                } else {
                    c.flags.cond(d.op() as u8)
                };
                if taken {
                    c.note_branch(join(high, target));
                    target
                } else {
                    next
                }
            }
            Jmp => {
                c.note_branch(join(high, target));
                target
            }
            JmpR => jump!(gpr!(d.rm())),
            JmpM => jump!(load!(u64)),
            UnaryR4 => {
                gpr!(d.rm()) = unary4(&mut c.flags, d.op(), gpr!(d.rm()) as u32).into();
                next
            }
            UnaryR8 => {
                gpr!(d.rm()) = unary8(&mut c.flags, d.op(), gpr!(d.rm()));
                next
            }
            TestRR4 => {
                let r = gpr!(d.rm()) & gpr!(d.reg());
                put(&mut c.flags, 4, u64::from(r as u32), false, false);
                next
            }
            TestRI4 => {
                let r = gpr!(d.rm()) as u32 & d.value as u32;
                put(&mut c.flags, 4, r.into(), false, false);
                next
            }
            TestMI4 => {
                let r = load!(u32) & imm!() as u32;
                put(&mut c.flags, 4, r.into(), false, false);
                next
            }
            TestRR8 => {
                put(&mut c.flags, 8, gpr!(d.rm()) & gpr!(d.reg()), false, false);
                next
            }
            TestRI8 => {
                put(&mut c.flags, 8, gpr!(d.rm()) & i64::from(d.value) as u64, false, false);
                next
            }
            TestRRN | TestRIN | TestMIN => {
                let (a, b) = match d.kind {
                    TestRRN => (gpr!(d.rm()) as u32, gpr!(d.reg()) as u32),
                    TestRIN => (gpr!(d.rm()) as u32, d.value as u32),
                    _ => (load_n!(), d.small() as u32),
                };
                put(&mut c.flags, d.size_n(), (a & b & d.mask_n()).into(), false, false);
                next
            }
            Slow => break,
            _ => {
                if rare(c, bus, d, high).is_none() {
                    break;
                }
                next
            }
        };
        left -= 1;
    }
    c.rip = join(high, rip);
    left
}

/// The less common instructions, none of them a branch: apart from `fast`,
/// whose few registers are the common ones'. None: `exec`'s.
#[allow(clippy::too_many_lines)]
#[inline(never)]
fn rare<B: Local>(c: &mut Cpu, bus: &mut B, d: Fields, high: u32) -> Option<()> {
    use Kind::*;
    operands!($ c bus d high (return None));
    /// The low bytes of a register, the rest kept.
    macro_rules! set_n {
        ($r:expr, $v:expr) => {{
            let r = &mut c.gpr[$r];
            *r = if d.wide() { *r & !0xffff } else { *r & !0xff } | u64::from($v);
        }};
    }
    match d.kind {
        Nop => {}
        AluRRN | AluRIN | AluRMN => {
            let (to, b) = match d.kind {
                AluRRN => (d.rm(), gpr!(d.reg()) as u32),
                AluRIN => (d.rm(), d.value as u32),
                _ => (d.reg(), load_n!()),
            };
            let a = gpr!(to) as u32 & d.mask_n();
            let r = alu4(&mut c.flags, d.op(), d.size_n(), d.mask_n(), a, b & d.mask_n());
            if d.op() & 7 != 7 {
                set_n!(to, r);
            }
        }
        MovRRN | MovRIN | MovRMN => {
            let (to, v) = match d.kind {
                MovRRN => (d.rm(), gpr!(d.reg()) as u32),
                MovRIN => (d.rm(), d.value as u32),
                _ => (d.reg(), load_n!()),
            };
            set_n!(to, v & d.mask_n());
        }
        Movs | Stos => {
            if c.flags.bits & DF != 0 {
                return None;
            }
            let (from, to) = (gpr!(RSI), gpr!(RDI));
            macro_rules! one {
                ($t:ty) => {{
                    let v = if d.kind == Movs { load!($t, from) } else { gpr!(RAX) as $t };
                    *get!(bus.at_mut::<{ size_of::<$t>() }>(to)) = v.to_le_bytes();
                }};
            }
            match d.op() {
                0 => one!(u8),
                1 => one!(u16),
                2 => one!(u32),
                _ => one!(u64),
            }
            gpr!(RDI) = to.wrapping_add(1 << d.op());
            if d.kind == Movs {
                gpr!(RSI) = from.wrapping_add(1 << d.op());
            }
        }
        Leave => {
            let bp = gpr!(RBP);
            gpr!(RBP) = load!(u64, bp);
            gpr!(RSP) = bp.wrapping_add(8);
        }
        UnaryM4 => {
            modify!(u32, |a| unary4(&mut c.flags, d.op(), a));
        }
        UnaryM8 => {
            modify!(u64, |a| unary8(&mut c.flags, d.op(), a));
        }
        ShiftRI4 | ShiftRC4 => {
            let n = if d.kind == ShiftRI4 { d.value as u32 } else { gpr!(RCX) as u32 };
            let n = n & 31;
            let mut v = gpr!(d.rm()) as u32;
            if n != 0 {
                v = shift4(&mut c.flags, d.op(), v, n);
            }
            gpr!(d.rm()) = v.into();
        }
        ShiftRI8 | ShiftRC8 => {
            let n = if d.kind == ShiftRI8 { d.value as u32 } else { gpr!(RCX) as u32 };
            let n = n & 63;
            if n != 0 {
                gpr!(d.rm()) = shift8(&mut c.flags, d.op(), gpr!(d.rm()), n);
            }
        }
        ImulRR4 | ImulRM4 | ImulRI4 => {
            let (a, b) = match d.kind {
                ImulRR4 => (gpr!(d.reg()) as u32, gpr!(d.rm()) as u32),
                ImulRM4 => (gpr!(d.reg()) as u32, load!(u32)),
                _ => (gpr!(d.rm()) as u32, d.value as u32),
            };
            gpr!(d.reg()) = imul4(&mut c.flags, a, b).into();
        }
        ImulRR8 | ImulRM8 | ImulRI8 => {
            let (a, b) = match d.kind {
                ImulRR8 => (gpr!(d.reg()), gpr!(d.rm())),
                ImulRM8 => (gpr!(d.reg()), load!(u64)),
                _ => (gpr!(d.rm()), i64::from(d.value) as u64),
            };
            gpr!(d.reg()) = imul8(&mut c.flags, a, b);
        }
        Cdq => {
            gpr!(RDX) = u64::from((gpr!(RAX) as i32 >> 31) as u32);
        }
        Cqo => {
            gpr!(RDX) = (gpr!(RAX) as i64 >> 63) as u64;
        }
        Cwde => {
            gpr!(RAX) = u64::from(gpr!(RAX) as i16 as u32);
        }
        Cdqe => {
            gpr!(RAX) = gpr!(RAX) as i32 as u64;
        }
        SetR => {
            let v = c.flags.cond(d.op() as u8);
            let r = &mut gpr!(d.rm());
            *r = *r & !0xff | u64::from(v);
        }
        SetM => {
            store!(u8, c.flags.cond(d.op() as u8).into());
        }
        CmovR4 | CmovM4 => {
            let v = if d.kind == CmovR4 { gpr!(d.rm()) as u32 } else { load!(u32) };
            let v = if c.flags.cond(d.op() as u8) { v } else { gpr!(d.reg()) as u32 };
            gpr!(d.reg()) = v.into();
        }
        CmovR8 | CmovM8 => {
            let v = if d.kind == CmovR8 { gpr!(d.rm()) } else { load!(u64) };
            if c.flags.cond(d.op() as u8) {
                gpr!(d.reg()) = v;
            }
        }
        BtRR4 | BtRR8 | BtRI4 | BtRI8 => {
            let n = match d.kind {
                BtRR4 | BtRR8 => gpr!(d.reg()) as u32,
                _ => d.value as u32,
            };
            let n = n & if matches!(d.kind, BtRR8 | BtRI8) { 63 } else { 31 };
            let bit = gpr!(d.rm()) >> n & 1;
            c.flags.put_status(CF, bit);
        }
        Bswap4 => {
            gpr!(d.rm()) = u64::from((gpr!(d.rm()) as u32).swap_bytes());
        }
        Bswap8 => {
            gpr!(d.rm()) = gpr!(d.rm()).swap_bytes();
        }
        XchgRR4 => {
            let (a, b) = (gpr!(d.rm()) as u32, gpr!(d.reg()) as u32);
            gpr!(d.rm()) = b.into();
            gpr!(d.reg()) = a.into();
        }
        XchgRR8 => {
            c.gpr.swap(d.rm(), d.reg());
        }
        XchgMR4 => {
            let v = gpr!(d.reg()) as u32;
            modify!(u32, |a| {
                gpr!(d.reg()) = a.into();
                v
            });
        }
        XchgMR8 => {
            let v = gpr!(d.reg());
            modify!(u64, |a| {
                gpr!(d.reg()) = a;
                v
            });
        }
        XaddMR4 => {
            let v = gpr!(d.reg()) as u32;
            modify!(u32, |a| {
                gpr!(d.reg()) = a.into();
                alu4(&mut c.flags, 0, 4, u32::MAX, a, v)
            });
        }
        XaddMR8 => {
            let v = gpr!(d.reg());
            modify!(u64, |a| {
                gpr!(d.reg()) = a;
                alu8(&mut c.flags, 0, a, v)
            });
        }
        CmpxchgMR4 => {
            let v = gpr!(d.reg()) as u32;
            modify!(u32, |a| {
                alu4(&mut c.flags, 7, 4, u32::MAX, gpr!(RAX) as u32, a);
                if a == gpr!(RAX) as u32 {
                    v
                } else {
                    gpr!(RAX) = a.into();
                    a
                }
            });
        }
        CmpxchgMR8 => {
            let v = gpr!(d.reg());
            modify!(u64, |a| {
                alu8(&mut c.flags, 7, gpr!(RAX), a);
                if a == gpr!(RAX) {
                    v
                } else {
                    gpr!(RAX) = a;
                    a
                }
            });
        }
        Cmpxchg16 => {
            let a = at!();
            if a & 15 != 0 {
                return None;
            }
            let p = get!(bus.at_mut::<16>(a));
            let (lo, hi) = halves(p);
            let equal = lo == gpr!(RAX) && hi == gpr!(RDX);
            if equal {
                *p = whole(gpr!(crate::cpu::RBX), gpr!(RCX));
            } else {
                gpr!(RAX) = lo;
                gpr!(RDX) = hi;
            }
            c.flags.put_status(crate::flags::ZF, if equal { crate::flags::ZF } else { 0 });
        }
        MovXX => {
            c.xmm[d.reg()] = c.xmm[d.rm()];
        }
        MovXM | MovXMA => {
            let a = at!();
            if d.kind == MovXMA && a & 15 != 0 {
                return None;
            }
            c.xmm[d.reg()] = load!(u128, a);
        }
        MovMX | MovMXA => {
            let a = at!();
            if d.kind == MovMXA && a & 15 != 0 {
                return None;
            }
            *get!(bus.at_mut::<16>(a)) = c.xmm[d.reg()].to_le_bytes();
        }
        LogicXX => {
            let (a, b) = (c.xmm[d.reg()], c.xmm[d.rm()]);
            c.xmm[d.reg()] = logic(d.op(), a, b);
        }
        MovXM4 => {
            c.xmm[d.reg()] = load!(u32).into();
        }
        MovXM8 => {
            c.xmm[d.reg()] = load!(u64).into();
        }
        MovMX4 => {
            store!(u32, c.xmm[d.reg()] as u32);
        }
        MovMX8 => {
            store!(u64, c.xmm[d.reg()] as u64);
        }
        MovXR4 => {
            c.xmm[d.reg()] = u128::from(gpr!(d.rm()) as u32);
        }
        MovXR8 => {
            c.xmm[d.reg()] = gpr!(d.rm()).into();
        }
        MovRX4 => {
            gpr!(d.rm()) = u64::from(c.xmm[d.reg()] as u32);
        }
        MovRX8 => {
            gpr!(d.rm()) = c.xmm[d.reg()] as u64;
        }
        SingleXX | SingleXM => {
            let b = if d.kind == SingleXX { c.xmm[d.rm()] as u32 } else { load!(u32) };
            let a = c.xmm[d.reg()];
            let (r, mxcsr) = single::run(d.op(), a as u32, b, c.mxcsr)?;
            c.mxcsr = mxcsr;
            if d.op() == single::COMPARE {
                c.flags.put_status(STATUS, r.into());
            } else {
                c.xmm[d.reg()] = a & !u128::from(u32::MAX) | u128::from(r);
            }
        }
        #[cfg(feature = "doubles")]
        LogicXM | ShuffleM | VectorM => {
            let a = at!();
            if a & 15 != 0 {
                return None;
            }
            let (a, b) = (c.xmm[d.reg()], load!(u128, a));
            c.xmm[d.reg()] = match d.kind {
                LogicXM => logic(d.op(), a, b),
                ShuffleM => shuffled(d.code() as i32, a, b),
                _ => {
                    let r;
                    (r, c.mxcsr) = lanes(d.code(), a, b, c.mxcsr)?;
                    r
                }
            };
        }
        #[cfg(feature = "doubles")]
        MovXX8 => c.xmm[d.reg()] = u128::from(c.xmm[d.rm()] as u64),
        #[cfg(feature = "doubles")]
        SingleXI => {
            let v = if d.op() != 0 { load!(u64) } else { load!(u32) as i32 as u64 };
            let (low, high) = (v as u32, (v >> 32) as u32);
            let (r, mxcsr) = single::run(single::FROM_INT, low, high, c.mxcsr)?;
            c.mxcsr = mxcsr;
            c.xmm[d.reg()] = c.xmm[d.reg()] & !u128::from(u32::MAX) | u128::from(r);
        }
        SingleXR => {
            let v = gpr!(d.rm());
            let v = if d.op() != 0 { v } else { i64::from(v as u32 as i32) as u64 };
            let (low, high) = (v as u32, (v >> 32) as u32);
            let (r, mxcsr) = single::run(single::FROM_INT, low, high, c.mxcsr)?;
            c.mxcsr = mxcsr;
            c.xmm[d.reg()] = c.xmm[d.reg()] & !u128::from(u32::MAX) | u128::from(r);
        }
        SingleRX => {
            let a = c.xmm[d.rm()] as u32;
            let (r, mxcsr) = single::run(single::TO_INT, a, 0, c.mxcsr)?;
            c.mxcsr = mxcsr;
            gpr!(d.reg()) = if d.op() != 0 { r as i32 as u64 } else { r.into() };
        }
        #[cfg(feature = "doubles")]
        DoubleXX | DoubleXM => {
            let b = if d.kind == DoubleXX { c.xmm[d.rm()] as u64 } else { load!(u64) };
            let a = c.xmm[d.reg()];
            let (r, mxcsr) = double::run(d.op(), a as u64, b, c.mxcsr)?;
            c.mxcsr = mxcsr;
            if d.op() == double::COMPARE {
                c.flags.put_status(STATUS, r);
            } else {
                c.xmm[d.reg()] = a & !u128::from(u64::MAX) | u128::from(r);
            }
        }
        #[cfg(feature = "doubles")]
        DoubleXR | DoubleXI => {
            let long = d.op() != 0;
            let v = match (d.kind == DoubleXR, long) {
                (true, _) => gpr!(d.rm()),
                (_, true) => load!(u64),
                _ => load!(u32).into(),
            };
            let v = if long { v } else { i64::from(v as u32 as i32) as u64 };
            let (r, mxcsr) = double::run(double::FROM_INT, v, 0, c.mxcsr)?;
            c.mxcsr = mxcsr;
            c.xmm[d.reg()] = c.xmm[d.reg()] & !u128::from(u64::MAX) | u128::from(r);
        }
        #[cfg(feature = "doubles")]
        DoubleRX => {
            let a = c.xmm[d.rm()] as u64;
            let (r, mxcsr) = double::run(double::TO_INT, a, 0, c.mxcsr)?;
            c.mxcsr = mxcsr;
            gpr!(d.reg()) = if d.op() != 0 { r } else { u64::from(r as u32) };
        }
        #[cfg(feature = "doubles")]
        Vector => {
            let (a, b) = (c.xmm[d.reg()], c.xmm[d.rm()]);
            (c.xmm[d.reg()], c.mxcsr) = lanes(d.value as u32, a, b, c.mxcsr)?;
        }
        #[cfg(feature = "doubles")]
        MovLM => {
            let v = load!(u64);
            c.xmm[d.reg()] = c.xmm[d.reg()] & !u128::from(u64::MAX) | u128::from(v);
        }
        #[cfg(feature = "doubles")]
        MovHM => {
            let v = load!(u64);
            c.xmm[d.reg()] = u128::from(c.xmm[d.reg()] as u64) | u128::from(v) << 64;
        }
        #[cfg(feature = "doubles")]
        MovMH => store!(u64, (c.xmm[d.reg()] >> 64) as u64),
        #[cfg(feature = "doubles")]
        NotR1 => gpr!(d.rm()) ^= 0xff,
        #[cfg(feature = "doubles")]
        Shuffle => {
            c.xmm[d.reg()] = shuffled(d.value, c.xmm[d.reg()], c.xmm[d.rm()]);
        }
        MulDivR4 | MulDivR8 => {
            if !mul_div(c, d.op(), d.kind == MulDivR8, gpr!(d.rm())) {
                return None;
            }
        }
        _ => return None,
    }
    Some(())
}

/// `LogicXX`.
#[inline(always)]
fn logic(op: u32, a: u128, b: u128) -> u128 {
    match op & 3 {
        0 => a & b,
        1 => !a & b,
        2 => a | b,
        _ => a ^ b,
    }
}

/// `Vector`, with MXCSR.
#[cfg(feature = "doubles")]
#[inline(always)]
fn lanes(code: u32, a: u128, b: u128, mxcsr: u32) -> Option<(u128, u32)> {
    let lanes = |v: u128| core::array::from_fn(|n| (v >> (32 * n)) as u32);
    let (r, mxcsr) = vector::run(code, lanes(a), lanes(b), mxcsr)?;
    Some((r.iter().rev().fold(0, |v, w| v << 32 | u128::from(*w)), mxcsr))
}

/// `Shuffle`.
#[cfg(feature = "doubles")]
#[inline(always)]
fn shuffled(code: i32, a: u128, b: u128) -> u128 {
    let from = [a, b];
    let word = |n: i32| {
        let of = code >> (3 * n);
        u128::from((from[(of >> 2 & 1) as usize] >> (32 * (of & 3))) as u32) << (32 * n)
    };
    word(0) | word(1) | word(2) | word(3)
}

#[inline(always)]
fn join(high: u32, low: u32) -> u64 {
    u64::from(high) << 32 | u64::from(low)
}

#[inline(always)]
fn halves(b: &[u8; 16]) -> (u64, u64) {
    let v = u128::from_le_bytes(*b);
    (v as u64, (v >> 64) as u64)
}

#[inline(always)]
fn whole(low: u64, high: u64) -> [u8; 16] {
    (u128::from(high) << 64 | u128::from(low)).to_le_bytes()
}
