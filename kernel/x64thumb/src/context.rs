//! What generated code and Rust share: `Context`, and the few pieces of
//! code every block uses (`Thunk`).
//!
//! Registers in generated code: r7 the `Cpu`, r8 the `Context`, r9 the
//! instructions left; r0 to r6 and r10 to r12 are the translator's to give
//! away, LR a value's for a moment. The guest's registers are in the `Cpu`
//! at every instruction's end: what a host register holds of them is a
//! copy.

use crate::t32::{Alu, Asm, Cond, LR, Mem, Op2, PC, Reg, Shift};
use core::mem::{offset_of, size_of};
use x64emu::Cpu;
use x64emu::cpu::RSP;
use x64emu::flags::{CF, OF, Op, SF, STATUS, ZF, mask, parity};

pub const CPU: Reg = 7;
pub const CTX: Reg = 8;
pub const LEFT: Reg = 9;

/// A page at hand: its first address, and where the chip has it.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Near {
    pub low: u32,
    pub high: u32,
    pub host: u32,
    _pad: u32,
}

impl Near {
    pub const fn new(low: u32, high: u32, host: u32) -> Self {
        Near { low, high, host, _pad: 0 }
    }
}

/// Slots for writes, by the low bits of the page's number.
pub const WRITES: usize = 32;
/// And for reads. Twice as many where there are partners: programs with
/// windows read a hundred pages by turns, and write a third of them.
pub const READS: usize = if cfg!(feature = "partners") { 64 } else { 32 };
/// With the feature `partners`, a page that has to leave its slot goes to
/// the slot whose number differs in the highest bit, and a miss looks there
/// before it asks Rust: two pages a program uses by turns, whose slot is
/// the same, both stay at hand. No page is in both places.
pub const PARTNERS: bool = cfg!(feature = "partners");
/// Operations that are Rust's (`x64emu::single`, `x64emu::double`).
pub const HELPERS: usize = SINGLES + DOUBLES + VECTORS;
const SINGLES: usize = 9;
pub const DOUBLES: usize = if cfg!(feature = "doubles") { x64emu::double::OPS as usize } else { 0 };
/// `x64emu::vector`, after the others.
const VECTORS: usize = if cfg!(feature = "doubles") { 1 } else { 0 };
/// Entries for indirect jumps.
pub const JUMPS: usize = 256;

#[derive(Clone)]
#[repr(C, align(16))]
pub struct Context {
    /// r0 to r7, r9 to r12 and LR while Rust runs.
    pub regs: [u32; 13],
    /// Where `Thunk::Enter` goes on.
    pub pc: u32,
    /// Why generated code came back: a `Thunk`.
    pub why: u32,
    /// The lazy flags: `lazy` says how.
    pub op: u32,
    pub a: [u32; 2],
    pub b: [u32; 2],
    pub m: [u32; 2],
    pub(crate) scratch: [u32; 2],
    /// Bits 32-63 of the running block's address.
    pub high: u32,
    /// The functions of `single`'s operations, then `double`'s.
    pub helpers: [u32; HELPERS],
    /// Pages of the program's own that hold no code. (Before the reads:
    /// LDRD reaches 1 KB.)
    pub writes: [Near; WRITES],
    pub reads: [Near; READS],
    /// Where indirect jumps went: bits 0-31 of an address, the others
    /// being `jumps_high`, and its code.
    pub jumps: [[u32; 2]; JUMPS],
    pub jumps_high: u32,
}

/// `Context::regs`' index of a register.
pub fn saved(r: Reg) -> usize {
    match r {
        0..=7 => r.into(),
        LR => 12,
        _ => usize::from(r) - 1,
    }
}

/// What a thunk that comes back changes: r0 to r3, r12 and LR (and the
/// flags).
pub const LOST: u16 = 0x100f;

/// The registers of `Context::regs`.
const SAVED: u16 = 0x5eff;

/// The lazy flags in the context. The word `op`: bits 0-3 the operation
/// here, 4-5 the operand's size (log2), 8-15 a shift's count; bits 16-17
/// INC (1) or DEC (2) since, which keep its CF, 20-21 their size, their
/// operand in `m`. Operands of 8 bytes are in `a` and `b`, shorter ones
/// (zeros above them) in `a[0]` and `a[1]`.
pub mod lazy {
    /// They are the `Cpu`'s.
    pub const NONE: u8 = 0;
    pub const SUB: u8 = 1;
    pub const ADD: u8 = 2;
    /// AND and its like: `a` is the result.
    pub const LOGIC: u8 = 3;
    /// `a[0]` has them as RFLAGS does.
    pub const BITS: u8 = 4;
    pub const SHL: u8 = 5;
    pub const SHR: u8 = 6;
    pub const SAR: u8 = 7;
    pub const IMUL: u8 = 8;
    /// `a` the result; the next word (`b[0]`, or `a[1]`): CF and OF.
    pub const OVER: u8 = 9;
    /// With SUB or ADD: `b` is bits 8-15, signed.
    pub const SMALL: u8 = 0x80;
    pub const INC: u8 = 1;
    pub const DEC: u8 = 2;
}

macro_rules! at {
    ($field:ident) => {
        offset_of!(Context, $field) as u32
    };
}

pub const AT_OP: u32 = at!(op);
pub const AT_A: u32 = at!(a);
pub const AT_B: u32 = at!(b);
pub const AT_M: u32 = at!(m);
const AT_READS: u32 = at!(reads);
const AT_WRITES: u32 = at!(writes);
const AT_JUMPS: u32 = at!(jumps);
const AT_SCRATCH: u32 = at!(scratch);
const AT_RSP: u32 = RSP as u32 * 8;

/// Code every block uses, by its place in `Context`'s table.
pub type Thunk = u8;

/// Called with the context: loads the registers and goes to `pc`.
pub const ENTER: Thunk = 0;
// These leave generated code, for good or for a while; behind the BL that
// led there is what `translate` says.
/// A way out whose target's code is not known, or the instructions are
/// spent. The target: 16 bits, from the block's first instruction on.
pub const LINK: Thunk = 1;
/// The same, all of bits 0-31.
pub const FAR: Thunk = 2;
/// An instruction for the interpreter.
pub const STEP: Thunk = 3;
/// To the address in r0 and r1, after as many instructions as the
/// halfword says.
pub const JUMP: Thunk = 4;
/// The same after a RET's POP.
pub const RET: Thunk = 5;
/// The status flags as if the processor had compared: x86's conditions are
/// then `translate::borrow`'s. (It leaves for flags it does not know, and
/// is tried again.)
pub const FLAGS: Thunk = 6;
/// `Context::why` alone: a memory access the pages at hand do not allow. Its
/// address is in r0 and r1; what the BL does not say it changes is as
/// before.
pub const MISS: Thunk = 7;
/// The same, to a page that must be there to write.
pub const MISS_WRITE: Thunk = 8;
/// `Context::why` alone: an operation `single` does not know the result of.
pub const ODD: Thunk = 9;
/// CALL's PUSH: the word is bits 0-31, the block's upper half the rest.
pub const PUSH_NEXT: Thunk = 10;
/// PUSH of r2 and r3.
pub const PUSH_PAIR: Thunk = 11;
/// PUSH and POP of each register; POP leaves the value in r0 and r1.
pub const PUSH: Thunk = 12;
pub const POP: Thunk = 28;
/// Scalar single precision (`x64emu::single`): XMM registers, the first in
/// bits 0-3 of the halfword, the second in bits 4-7; or in r0, for
/// `SINGLE_M`. The operations by number.
pub const SINGLE: Thunk = 44;
pub const SINGLE_M: Thunk = 51;
/// CVTSI2SS of 4 and 8 bytes, and CVTTSS2SI to them: the first operand is
/// in bits 0-3.
pub const FROM_INT: Thunk = 58;
pub const TO_INT: Thunk = 60;
/// Scalar double precision (`x64emu::double`) likewise, but that the
/// operation is in bits 8-11 of the halfword: the second operand a
/// register or in r0 and r1; then the same for `double::COMPARE`.
pub const DOUBLE: Thunk = 62;
pub const DOUBLE_M: Thunk = 63;
pub const COMPARE_D: Thunk = 64;
pub const COMPARE_DM: Thunk = 65;
/// CVTSI2SD of 4 and 8 bytes, of those in r0 and r1, and CVTTSD2SI to them.
pub const FROM_INT_D: Thunk = 66;
pub const FROM_INT_DM: Thunk = 68;
pub const TO_INT_D: Thunk = 70;
/// `x64emu::vector`: XMM registers as for `SINGLE`, the code in the next
/// halfword.
pub const VECTOR: Thunk = 72;
/// The same, the second operand where r2 leads.
pub const VECTOR_M: Thunk = 73;
/// CVTSI2SS of 4 and 8 bytes in r0 and r1.
pub const FROM_INT_M: Thunk = 74;
/// Memory accesses: `access`.
pub const ACCESS: Thunk = if cfg!(feature = "doubles") { 76 } else { DOUBLE };
pub const COUNT: usize = ACCESS as usize + FORMS * OPS;
/// Room for the thunks, in bytes.
pub const ROOM: usize =
    if cfg!(feature = "doubles") { 5120 } else { 4608 } + if PARTNERS { 160 } else { 0 };

/// How a memory access tells its address: a halfword behind the BL, with
/// the register of the value in bits 0-3, and maybe more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Form {
    /// RSP and bits 4-15.
    Stack,
    /// The register in bits 4-7, and bits 8-15 (signed) times the
    /// operand's size, 8 at most.
    Short,
    /// The register in bits 4-7; that in 8-11 shifted by bits 12-13, unless
    /// bit 14 is set; and the next halfword (signed).
    Long,
    /// r0 and r1.
    Pair,
    /// The next word, with the block's upper half.
    Const,
}

pub const FORMS: usize = 5;

impl Form {
    pub const ALL: [Form; FORMS] = [Form::Stack, Form::Short, Form::Long, Form::Pair, Form::Const];
    /// Bytes behind the BL.
    pub fn bytes(self) -> u32 {
        [2, 2, 4, 2, 6][self as usize]
    }
}

/// What a memory access does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Access {
    /// Loads to r0 (and r1), zeros or signs above.
    Get1,
    Get1S,
    Get2,
    Get2S,
    Get4,
    Get8,
    /// To a guest register (zeros above), and to r0 (and r1).
    Load1,
    Load2,
    Load4,
    Load8,
    /// To r0 (and r1) from a page that can be written; r2 is where the
    /// processor finds it.
    Open1,
    Open2,
    Open4,
    Open8,
    /// Stores of a guest register.
    Store1,
    Store2,
    Store4,
    Store8,
    /// Stores of r2 (and r3).
    Put1,
    Put2,
    Put4,
    Put8,
    /// An XMM register's 16 bytes; A: they must be aligned.
    LoadX,
    LoadXA,
    StoreX,
    StoreXA,
}

pub const OPS: usize = 26;

impl Access {
    pub const ALL: [Access; OPS] = {
        use Access::*;
        [
            Get1, Get1S, Get2, Get2S, Get4, Get8, Load1, Load2, Load4, Load8, Open1, Open2, Open4,
            Open8, Store1, Store2, Store4, Store8, Put1, Put2, Put4, Put8, LoadX, LoadXA, StoreX,
            StoreXA,
        ]
    };

    /// log2 of the bytes.
    pub fn size(self) -> u8 {
        use Access::*;
        match self {
            Get1 | Get1S | Load1 | Open1 | Store1 | Put1 => 0,
            Get2 | Get2S | Load2 | Open2 | Store2 | Put2 => 1,
            Get4 | Load4 | Open4 | Store4 | Put4 => 2,
            Get8 | Load8 | Open8 | Store8 | Put8 => 3,
            LoadX | LoadXA | StoreX | StoreXA => 4,
        }
    }

    pub fn writes(self) -> bool {
        self as u8 >= Access::Open1 as u8 && !matches!(self, Access::LoadX | Access::LoadXA)
    }

    pub fn puts(self) -> bool {
        use Access::*;
        matches!(self, Put1 | Put2 | Put4 | Put8)
    }

    pub fn aligned(self) -> bool {
        matches!(self, Access::LoadXA | Access::StoreXA)
    }
}

pub fn access(form: Form, op: Access) -> Thunk {
    ACCESS + form as u8 * OPS as u8 + op as u8
}

/// Writes the thunks: where each is.
pub fn thunks(a: &mut Asm<'_>) -> [u16; COUNT] {
    use Alu::*;
    use Op2::*;
    let mut at = [0; COUNT];

    at[ENTER as usize] = a.at as u16;
    a.push(0x4ff0);
    a.mov(CTX, 0);
    a.many(true, CTX, SAVED);
    a.mem(Mem::Ldr, PC, CTX, at!(pc));

    let back = a.at;
    a.mem(Mem::Str, 0, CTX, at!(why));
    a.pop(0x8ff0);
    let leave = |a: &mut Asm<'_>, why: Thunk| {
        a.many(false, CTX, SAVED);
        a.imm(0, why.into());
        a.b(back as i32);
    };
    for why in [LINK, FAR, STEP] {
        at[why as usize] = a.at as u16;
        leave(a, why);
    }
    // A miss of what stores r2 and r3, which are in `scratch`.
    let miss_pair = a.at;
    a.pair(true, 2, 3, CTX, AT_SCRATCH);
    let miss_write = a.at;
    partner(a, AT_WRITES);
    leave(a, MISS_WRITE);
    let miss_read = a.at;
    partner(a, AT_READS);
    leave(a, MISS);
    let miss = [miss_read, miss_write, miss_pair];

    at[RET as usize] = a.at as u16;
    a.pair(true, 0, 1, CPU, AT_RSP);
    find(a, AT_READS, 3, false, miss_read);
    a.pair(true, 0, 3, CPU, AT_RSP);
    a.alu(Add, true, 0, 0, I(8));
    a.alu(Adc, false, 3, 3, I(0));
    a.pair(false, 0, 3, CPU, AT_RSP);
    a.mem(Mem::Ldr, 0, 2, 0);
    a.mem(Mem::Ldr, 1, 2, 4);
    at[JUMP as usize] = a.at as u16;
    a.mem_at_lr(Mem::Ldrh, 3, 0);
    a.alu(Sub, true, LEFT, LEFT, R(3));
    let spent = a.b_if_short(Cond::Le);
    a.alu(Eor, false, 2, 0, S(0, Shift::Lsr, 6));
    a.field(false, 2, 2, 0, JUMPS.ilog2() as u8);
    a.alu(Add, false, 2, CTX, S(2, Shift::Lsl, 3));
    a.addw(2, 2, AT_JUMPS as i32);
    // (`jumps_high` is `high` while generated code runs.)
    a.mem(Mem::Ldr, 12, CTX, at!(high));
    a.mem(Mem::Ldr, 3, 2, 0);
    a.cmp(12, R(1));
    a.it(Cond::Eq, &[]);
    a.cmp(3, R(0));
    let other = a.b_if_short(Cond::Ne);
    a.mem(Mem::Ldr, PC, 2, 4);
    a.land_short(spent);
    a.land_short(other);
    leave(a, JUMP);

    at[FLAGS as usize] = a.at as u16;
    flags(a);
    leave(a, FLAGS);

    // PUSH: the new RSP is in r0 and r1 when its page is found.
    let below = |a: &mut Asm<'_>| {
        a.pair(true, 0, 1, CPU, AT_RSP);
        a.alu(Sub, true, 0, 0, I(8));
        a.alu(Sbc, false, 1, 1, I(0));
    };
    at[PUSH_NEXT as usize] = a.at as u16;
    below(a);
    find(a, AT_WRITES, 3, false, miss_write);
    a.pair(false, 0, 1, CPU, AT_RSP);
    a.mem_at_lr(Mem::Ldr, 0, 0);
    a.mem(Mem::Str, 0, 2, 0);
    a.mem(Mem::Ldr, 0, CTX, at!(high));
    a.mem(Mem::Str, 0, 2, 4);
    a.addw(LR, LR, 4);
    a.bx(LR);
    at[PUSH_PAIR as usize] = a.at as u16;
    a.pair(false, 2, 3, CTX, AT_SCRATCH);
    below(a);
    find(a, AT_WRITES, 3, false, miss_pair);
    let store = a.at;
    a.pair(false, 0, 1, CPU, AT_RSP);
    a.pair(true, 0, 1, CTX, AT_SCRATCH);
    a.mem(Mem::Str, 0, 2, 0);
    a.mem(Mem::Str, 1, 2, 4);
    a.bx(LR);
    let push = a.at;
    a.pair(true, 0, 1, 2, 0);
    a.pair(false, 0, 1, CTX, AT_SCRATCH);
    below(a);
    find(a, AT_WRITES, 3, false, miss_write);
    a.b(store as i32);
    let pop = a.at;
    a.mem(Mem::Str, 2, CTX, AT_SCRATCH);
    a.pair(true, 0, 1, CPU, AT_RSP);
    find(a, AT_READS, 3, false, miss_read);
    a.alu(Add, true, 0, 0, I(8));
    a.alu(Adc, false, 1, 1, I(0));
    a.pair(false, 0, 1, CPU, AT_RSP);
    a.mem(Mem::Ldr, 0, 2, 0);
    a.mem(Mem::Ldr, 1, 2, 4);
    a.mem(Mem::Ldr, 2, CTX, AT_SCRATCH);
    a.pair(false, 0, 1, 2, 0);
    a.bx(LR);
    for (first, to) in [(PUSH, push), (POP, pop)] {
        for g in 0..16 {
            at[(first + g) as usize] = a.at as u16;
            a.addw(2, CPU, i32::from(g) * 8);
            a.b(to as i32);
        }
    }

    singles(a, &mut at, back);
    #[cfg(feature = "doubles")]
    doubles(a, &mut at, back);

    // Memory accesses: the common ones in one piece.
    for (form, ops) in HOT {
        for &op in ops {
            at[access(form, op) as usize] = a.at as u16;
            address(a, form, op.size().min(3));
            act(a, op, miss[usize::from(op.writes()) + usize::from(op.puts())]);
            a.addw(LR, LR, form.bytes() as i32);
            a.bx(LR);
        }
    }
    // The others in two: the way to the address goes on to the address in
    // r12, and that returns to the one on the stack.
    let miss = miss.map(|to| {
        let at = a.at;
        a.add_sp(4);
        a.b(to as i32);
        at
    });
    let mut actions = [0; OPS];
    for op in Access::ALL {
        let last = |a: &mut Asm<'_>| {
            a.addw(3, LR, Form::Pair.bytes() as i32);
            a.push(1 << 3);
        };
        at[access(Form::Pair, op) as usize] = a.at as u16;
        if op.puts() {
            a.pair(false, 2, 3, CTX, AT_SCRATCH);
        }
        last(a);
        actions[op as usize] = a.at;
        act(a, op, miss[usize::from(op.writes()) + usize::from(op.puts())]);
        a.pop(1 << PC);
    }
    for form in [Form::Stack, Form::Short, Form::Long, Form::Const] {
        let mut ways = [0; 4];
        for size in 0..4 {
            if size > 0 && form != Form::Short {
                ways[usize::from(size)] = ways[0];
                continue;
            }
            ways[usize::from(size)] = a.at;
            address(a, form, size);
            a.addw(3, LR, form.bytes() as i32);
            a.push(1 << 3);
            // The code follows the context.
            a.alu(Add, false, 12, 12, R(CTX));
            a.bx(12);
        }
        for op in Access::ALL {
            let entry = &mut at[access(form, op) as usize];
            if *entry != 0 {
                continue;
            }
            *entry = a.at as u16;
            if op.puts() {
                a.pair(false, 2, 3, CTX, AT_SCRATCH);
            }
            a.movw(12, (size_of::<Context>() + actions[op as usize]) as u16 | 1);
            a.b(ways[usize::from(op.size().min(3))] as i32);
        }
    }
    at
}

/// Calls Rust with r0, r1 and MXCSR; r3 is where the function's address is
/// in `Context::helpers`. To `odd` if it does not know.
fn helper(a: &mut Asm<'_>, odd: usize) {
    // (With LR there SP is a multiple of 8, as a function wants it.)
    a.push(1 << LR);
    a.mem(Mem::Ldr, 2, CPU, offset_of!(Cpu, mxcsr) as u32);
    a.alu(Alu::Add, false, 3, 3, Op2::R(CTX));
    a.mem(Mem::Ldr, 3, 3, at!(helpers));
    a.blx(3);
    a.pop(1 << 3);
    a.mov(LR, 3);
    a.cmn(1, Op2::I(1));
    a.b_if_back(Cond::Eq, odd);
    a.mem(Mem::Str, 1, CPU, offset_of!(Cpu, mxcsr) as u32);
}

/// To `to` the place of the register in bits `lsb` to `lsb` + 3 behind the
/// BL: 1 << `log` bytes each.
fn register(a: &mut Asm<'_>, to: Reg, lsb: u8, log: u8) {
    a.mem_at_lr(Mem::Ldrh, to, 0);
    a.field(false, to, to, lsb, 4);
    a.alu(Alu::Add, false, to, CPU, Op2::S(to, Shift::Lsl, log));
}

fn singles(a: &mut Asm<'_>, at: &mut [u16; COUNT], back: usize) {
    use x64emu::single;
    const XMM: u32 = offset_of!(Cpu, xmm) as u32;
    let odd = a.at;
    a.many(false, CTX, SAVED);
    a.imm(0, ODD.into());
    a.b(back as i32);
    let end = |a: &mut Asm<'_>| {
        a.addw(LR, LR, 2);
        a.bx(LR);
    };
    let result = |a: &mut Asm<'_>| {
        register(a, 2, 0, 4);
        a.mem(Mem::Str, 0, 2, XMM);
        end(a);
    };

    // r3: the operation, r1: the second operand.
    let mut first = [0; 2];
    for (compare, first) in first.iter_mut().enumerate() {
        *first = a.at;
        register(a, 2, 0, 4);
        a.mem(Mem::Ldr, 0, 2, XMM);
        helper(a, odd);
        if compare != 0 {
            a.mem(Mem::Str, 0, CTX, AT_A);
            a.imm(1, lazy::BITS.into());
            a.mem(Mem::Str, 1, CTX, AT_OP);
            end(a);
        } else {
            result(a);
        }
    }
    for op in 0..=single::COMPARE {
        let to = first[usize::from(op == single::COMPARE)];
        at[usize::from(SINGLE) + op as usize] = a.at as u16;
        a.imm(3, op * 4);
        register(a, 2, 4, 4);
        a.mem(Mem::Ldr, 1, 2, XMM);
        a.b(to as i32);
        at[usize::from(SINGLE_M) + op as usize] = a.at as u16;
        a.imm(3, op * 4);
        a.mov(1, 0);
        a.b(to as i32);
    }
    for long in [false, true] {
        at[usize::from(FROM_INT) + usize::from(long)] = a.at as u16;
        register(a, 2, 4, 3);
        a.pair(true, 0, 1, 2, 0);
        #[cfg(feature = "doubles")]
        {
            at[usize::from(FROM_INT_M) + usize::from(long)] = a.at as u16;
        }
        if !long {
            a.shift(Shift::Asr, false, 1, 0, 31);
        }
        a.imm(3, single::FROM_INT * 4);
        helper(a, odd);
        result(a);
        at[usize::from(TO_INT) + usize::from(long)] = a.at as u16;
        register(a, 2, 4, 4);
        a.mem(Mem::Ldr, 0, 2, XMM);
        a.imm(3, single::TO_INT * 4);
        helper(a, odd);
        if long {
            a.shift(Shift::Asr, false, 1, 0, 31);
        } else {
            a.imm(1, 0);
        }
        register(a, 2, 0, 3);
        a.pair(false, 0, 1, 2, 0);
        end(a);
    }
}

/// Calls Rust with a double-precision number in r0 and r1 and one in r2 and
/// r3; r12 is 4 times the operation. To `odd` if it does not know.
#[cfg(feature = "doubles")]
fn double_helper(a: &mut Asm<'_>, odd: usize) {
    a.push(1 << LR);
    a.alu(Alu::Add, false, 12, 12, Op2::R(CTX));
    a.mem(Mem::Ldr, 12, 12, at!(helpers) + 4 * SINGLES as u32);
    a.mem(Mem::Ldr, LR, CPU, offset_of!(Cpu, mxcsr) as u32);
    // The fifth parameter; twice, for SP (`helper`).
    a.push(1 << LR);
    a.push(1 << LR);
    a.blx(12);
    a.pop(1 << 2 | 1 << 3);
    a.pop(1 << 3);
    a.mov(LR, 3);
    a.cmn(1, Op2::I(1));
    a.b_if_back(Cond::Eq, odd);
}

/// `singles` for `double`.
#[cfg(feature = "doubles")]
fn doubles(a: &mut Asm<'_>, at: &mut [u16; COUNT], back: usize) {
    use x64emu::double;
    const XMM: u32 = offset_of!(Cpu, xmm) as u32;
    let odd = a.at;
    a.many(false, CTX, SAVED);
    a.imm(0, ODD.into());
    a.b(back as i32);
    let end = |a: &mut Asm<'_>| {
        a.addw(LR, LR, 2);
        a.bx(LR);
    };
    at[usize::from(VECTOR)] = a.at as u16;
    register(a, 2, 4, 4);
    a.addw(2, 2, XMM as i32);
    at[usize::from(VECTOR_M)] = a.at as u16;
    register(a, 1, 0, 4);
    a.addw(1, 1, XMM as i32);
    a.mem_at_lr(Mem::Ldrh, 0, 2);
    a.mem(Mem::Ldr, 3, CPU, offset_of!(Cpu, mxcsr) as u32);
    a.push(1 << LR);
    a.mem(Mem::Ldr, 12, CTX, at!(helpers) + 4 * (SINGLES + DOUBLES) as u32);
    a.blx(12);
    a.pop(1 << 3);
    a.mov(LR, 3);
    a.cmp(0, Op2::I(0));
    a.b_if_back(Cond::Eq, odd);
    a.addw(LR, LR, 4);
    a.bx(LR);

    // The second operand is in r2 and r3.
    let compare = a.at;
    register(a, 0, 0, 4);
    a.pair(true, 0, 1, 0, XMM);
    a.imm(12, double::COMPARE * 4);
    double_helper(a, odd);
    a.mem(Mem::Str, 0, CTX, AT_A);
    a.imm(1, lazy::BITS.into());
    a.mem(Mem::Str, 1, CTX, AT_OP);
    end(a);
    let any = a.at;
    a.mem_at_lr(Mem::Ldrh, 12, 0);
    a.field(false, 12, 12, 8, 4);
    a.shift(Shift::Lsl, false, 12, 12, 2);
    register(a, 0, 0, 4);
    a.pair(true, 0, 1, 0, XMM);
    let known = a.at;
    double_helper(a, odd);
    register(a, 2, 0, 4);
    a.pair(false, 0, 1, 2, XMM);
    end(a);
    for (thunk, to) in [(DOUBLE, any), (COMPARE_D, compare)] {
        at[usize::from(thunk)] = a.at as u16;
        register(a, 2, 4, 4);
        a.pair(true, 2, 3, 2, XMM);
        a.b(to as i32);
        // (`DOUBLE_M`, `COMPARE_DM`)
        at[usize::from(thunk) + 1] = a.at as u16;
        a.mov(2, 0);
        a.mov(3, 1);
        a.b(to as i32);
    }
    for long in [false, true] {
        at[usize::from(FROM_INT_D) + usize::from(long)] = a.at as u16;
        register(a, 2, 4, 3);
        a.pair(true, 0, 1, 2, 0);
        at[usize::from(FROM_INT_DM) + usize::from(long)] = a.at as u16;
        if !long {
            a.shift(Shift::Asr, false, 1, 0, 31);
        }
        a.imm(12, double::FROM_INT * 4);
        a.b(known as i32);
        at[usize::from(TO_INT_D) + usize::from(long)] = a.at as u16;
        register(a, 0, 4, 4);
        a.pair(true, 0, 1, 0, XMM);
        a.imm(12, double::TO_INT * 4);
        double_helper(a, odd);
        if long {
            a.shift(Shift::Asr, false, 1, 0, 31);
        }
        register(a, 2, 0, 3);
        a.pair(false, 0, 1, 2, 0);
        end(a);
    }
}

/// The accesses in one piece: most of what programs do.
const HOT: [(Form, &[Access]); 2] = {
    use Access::*;
    [(Form::Stack, &[Load8, Store8, Get8]), (Form::Short, &[Load8, Store8, Load4, Store4, Load1])]
};

/// How many there are in a table.
const fn slots(table: u32) -> usize {
    if table == AT_WRITES { WRITES } else { READS }
}

/// Finds the page of the address in r0 and r1 for 1 << `size` bytes: r2 is
/// where the processor has them. r3 and r12 are changed; r0 and r1 stay.
fn find(a: &mut Asm<'_>, table: u32, size: u8, aligned: bool, miss: usize) {
    use Alu::*;
    use Op2::*;
    if aligned {
        a.tst(0, I(15));
        a.b_if_back(Cond::Ne, miss);
    }
    a.field(false, 2, 0, 12, slots(table).ilog2() as u8);
    a.alu(Add, false, 2, CTX, S(2, Shift::Lsl, 4));
    a.pair(true, 3, 12, 2, table);
    a.alu(Eor, false, 12, 12, R(1));
    a.alu(Sub, true, 3, 0, R(3));
    let last = (1u32 << size) - 1;
    if last != 0 {
        a.alu(Add, true, 3, 3, I(last));
    }
    a.alu(Orr, true, 12, 12, S(3, Shift::Lsr, 12));
    a.b_if_back(Cond::Ne, miss);
    a.mem(Mem::Ldr, 2, 2, table + 8);
    a.alu(Add, true, 2, 2, R(3));
    if last != 0 {
        a.alu(Sub, true, 2, 2, I(last));
    }
}

/// After `find` failed for the address in r0 and r1: if the page is in the
/// partner's slot, the two change places and the thunk's caller calls it
/// again. (An access across the page's end fails again then, and goes on
/// here, as the page is not there any more.) r12 is changed.
fn partner(a: &mut Asm<'_>, table: u32) {
    use Alu::*;
    use Op2::*;
    if !PARTNERS {
        return;
    }
    const MORE: u16 = 0b1111_1100;
    a.push(MORE);
    a.field(false, 2, 0, 12, slots(table).ilog2() as u8);
    a.alu(Eor, false, 3, 2, I(slots(table) as u32 / 2));
    a.alu(Add, false, 2, CTX, S(2, Shift::Lsl, 4));
    a.alu(Add, false, 3, CTX, S(3, Shift::Lsl, 4));
    a.pair(true, 4, 5, 3, table);
    a.alu(Eor, false, 12, 5, R(1));
    a.alu(Eor, false, 6, 4, R(0));
    a.alu(Orr, true, 12, 12, S(6, Shift::Lsr, 12));
    let other = a.b_if_short(Cond::Ne);
    a.pair(true, 6, 7, 2, table);
    a.pair(false, 4, 5, 2, table);
    a.pair(false, 6, 7, 3, table);
    a.mem(Mem::Ldr, 4, 3, table + 8);
    a.mem(Mem::Ldr, 5, 2, table + 8);
    a.mem(Mem::Str, 4, 2, table + 8);
    a.mem(Mem::Str, 5, 3, table + 8);
    a.pop(MORE);
    a.addw(12, LR, -4);
    a.bx(12);
    a.land_short(other);
    a.pop(MORE);
}

/// The address of a form to r0 and r1; r12 stays. `by`: log2 of what
/// `Short` counts in.
fn address(a: &mut Asm<'_>, form: Form, by: u8) {
    use Alu::*;
    use Op2::*;
    match form {
        Form::Stack => {
            a.mem_at_lr(Mem::Ldrh, 2, 0);
            a.pair(true, 0, 1, CPU, AT_RSP);
            a.alu(Add, true, 0, 0, S(2, Shift::Lsr, 4));
            a.alu(Adc, false, 1, 1, I(0));
        }
        Form::Short => {
            a.mem_at_lr(Mem::Ldrh, 2, 0);
            a.field(false, 3, 2, 4, 4);
            a.alu(Add, false, 3, CPU, S(3, Shift::Lsl, 3));
            a.pair(true, 0, 1, 3, 0);
            a.field(true, 2, 2, 8, 8);
            a.alu(Add, true, 0, 0, if by == 0 { R(2) } else { S(2, Shift::Lsl, by) });
            a.alu(Adc, false, 1, 1, S(2, Shift::Asr, 31));
        }
        Form::Long => {
            a.mem_at_lr(Mem::Ldrsh, 2, 2);
            a.mem_at_lr(Mem::Ldrh, 3, 0);
            a.field(false, 3, 3, 4, 4);
            a.alu(Add, false, 3, CPU, S(3, Shift::Lsl, 3));
            a.pair(true, 0, 1, 3, 0);
            a.alu(Add, true, 0, 0, R(2));
            a.alu(Adc, false, 1, 1, S(2, Shift::Asr, 31));
            a.mem_at_lr(Mem::Ldrh, 2, 0);
            a.tst(2, I(1 << 14));
            let none = a.b_if_short(Cond::Ne);
            a.field(false, 3, 2, 8, 4);
            a.alu(Add, false, 3, CPU, S(3, Shift::Lsl, 3));
            a.field(false, 2, 2, 12, 2);
            a.push(1 << 4);
            a.mov(4, 2);
            a.pair(true, 2, 3, 3, 0);
            a.shift_by(Shift::Lsl, 3, 3, 4);
            a.push(1 << 2);
            a.alu(Rsb, false, 4, 4, I(32));
            a.shift_by(Shift::Lsr, 2, 2, 4);
            a.alu(Orr, false, 3, 3, R(2));
            a.alu(Rsb, false, 4, 4, I(32));
            a.pop(1 << 2);
            a.shift_by(Shift::Lsl, 2, 2, 4);
            a.pop(1 << 4);
            a.alu(Add, true, 0, 0, R(2));
            a.alu(Adc, true, 1, 1, R(3));
            a.land_short(none);
        }
        Form::Pair => {}
        Form::Const => {
            a.mem_at_lr(Mem::Ldr, 0, 2);
            a.mem(Mem::Ldr, 1, CTX, at!(high));
        }
    }
}

/// `op` at the address in r0 and r1.
fn act(a: &mut Asm<'_>, op: Access, miss: usize) {
    use Access::*;
    use Alu::*;
    use Op2::*;
    let size = op.size();
    let table = if op.writes() { AT_WRITES } else { AT_READS };
    find(a, table, size, op.aligned(), miss);
    // The guest register's place, but for the XMM registers'.
    let value = |a: &mut Asm<'_>, to| {
        a.mem_at_lr(Mem::Ldrh, 12, 0);
        a.alu(And, false, 12, 12, I(15));
        a.alu(Add, false, to, CPU, S(12, Shift::Lsl, 3));
    };
    match op {
        Get1 | Load1 | Open1 => a.mem(Mem::Ldrb, 0, 2, 0),
        Get1S => a.mem(Mem::Ldrsb, 0, 2, 0),
        Get2 | Load2 | Open2 => a.mem(Mem::Ldrh, 0, 2, 0),
        Get2S => a.mem(Mem::Ldrsh, 0, 2, 0),
        Get4 | Load4 | Open4 | Get8 | Load8 | Open8 => {
            a.mem(Mem::Ldr, 0, 2, 0);
            if size == 3 {
                a.mem(Mem::Ldr, 1, 2, 4);
            }
        }
        Store1 | Store2 | Store4 | Store8 => {
            value(a, 3);
            a.mem(Mem::Ldr, 0, 3, 0);
            if size == 3 {
                a.mem(Mem::Ldr, 1, 3, 4);
            }
        }
        Put1 | Put2 | Put4 | Put8 => a.pair(true, 0, 1, CTX, AT_SCRATCH),
        LoadX | LoadXA | StoreX | StoreXA => {
            a.mem_at_lr(Mem::Ldrh, 12, 0);
            a.alu(And, false, 12, 12, I(15));
            a.alu(Add, false, 3, CPU, S(12, Shift::Lsl, 4));
            a.addw(3, 3, offset_of!(Cpu, xmm) as i32);
            for at in [0, 8] {
                if op.writes() {
                    a.pair(true, 0, 1, 3, at);
                    a.mem(Mem::Str, 0, 2, at);
                    a.mem(Mem::Str, 1, 2, at + 4);
                } else {
                    a.mem(Mem::Ldr, 0, 2, at);
                    a.mem(Mem::Ldr, 1, 2, at + 4);
                    a.pair(false, 0, 1, 3, at);
                }
            }
        }
    }
    match op {
        Load1 | Load2 | Load4 | Load8 => {
            value(a, 3);
            if size != 3 {
                a.imm(1, 0);
            }
            a.pair(false, 0, 1, 3, 0);
        }
        Store1 | Store2 | Store4 | Store8 | Put1 | Put2 | Put4 | Put8 => {
            a.mem([Mem::Strb, Mem::Strh, Mem::Str, Mem::Str][usize::from(size)], 0, 2, 0);
            if size == 3 {
                a.mem(Mem::Str, 1, 2, 4);
            }
        }
        _ => {}
    }
}

/// `FLAGS` but for its way out, which follows.
fn flags(a: &mut Asm<'_>) {
    use Alu::*;
    use Op2::*;
    const N: u32 = 1 << 31;
    const Z: u32 = 1 << 30;
    const C: u32 = 1 << 29;
    const V: u32 = 1 << 28;
    /// Z of r0 and r1 into the flags in r2.
    fn both(a: &mut Asm<'_>) {
        a.alu(Orr, true, 0, 0, R(1));
        a.it(Cond::Eq, &[false]);
        a.alu(Orr, false, 2, 2, I(Z));
        a.alu(Bic, false, 2, 2, I(Z));
    }

    a.mem(Mem::Ldr, 3, CTX, AT_OP);
    a.alu(And, false, 2, 3, I(15));
    a.alu(Sub, true, 2, 2, I(1));
    a.cmp(2, I(u32::from(lazy::BITS) - 1));
    let out = a.b_if(Cond::Hi);
    a.shift(Shift::Lsr, true, 2, 3, 16);
    let simple = a.b_if_short(Cond::Eq);

    // INC or DEC, 1 or -1 added: all but C are its own.
    a.mem(Mem::Str, LR, CTX, at!(scratch));
    let call = a.at;
    a.bl(0);
    a.mem(Mem::Ldr, LR, CTX, at!(scratch));
    a.mrs(12);
    a.mem(Mem::Ldrh, 3, CTX, AT_OP + 2);
    a.pair(true, 0, 1, CTX, AT_M);
    a.tst(3, I(lazy::INC.into()));
    a.it(Cond::Ne, &[false]);
    a.imm(2, 1);
    a.imm(2, u32::MAX);
    a.shift(Shift::Lsr, true, 3, 3, 5); // C: 8 bytes, not 4
    let four = a.b_if_short(Cond::Lo);
    a.alu(Add, true, 0, 0, R(2));
    a.alu(Adc, true, 1, 1, S(2, Shift::Asr, 31));
    a.mrs(2);
    both(a);
    let merge = a.at;
    a.field(false, 12, 12, 29, 1);
    a.insert(2, 12, 29, 1);
    a.msr(2);
    a.bx(LR);
    a.land_short(four);
    a.alu(Add, true, 0, 0, R(2));
    a.mrs(2);
    a.b(merge as i32);

    a.land_short(simple);
    let base = a.at;
    a.at = call;
    a.bl(base as i32);
    a.at = base;
    a.alu(And, false, 2, 3, I(15));
    a.cmp(2, I(lazy::BITS.into()));
    let bits = a.b_if(Cond::Eq);
    a.pair(true, 0, 1, CTX, AT_A);
    a.field(false, 12, 3, 4, 2);
    a.cmp(12, I(3));
    let small = a.b_if(Cond::Ne);
    a.pair(true, 2, 12, CTX, AT_B);
    a.tst(3, I(lazy::SMALL.into()));
    a.it(Cond::Ne, &[true]);
    a.field(true, 2, 3, 8, 8);
    a.shift(Shift::Asr, false, 12, 2, 31);
    a.alu(And, false, 3, 3, I(15));
    a.cmp(3, I(lazy::ADD.into()));
    let add = a.b_if_short(Cond::Eq);
    let logic = a.b_if_short(Cond::Hi);
    a.alu(Sub, true, 0, 0, R(2));
    a.alu(Sbc, true, 1, 1, R(12));
    a.mrs(2);
    let zero = a.at;
    both(a);
    a.msr(2);
    a.bx(LR);
    a.land_short(add);
    a.alu(Add, true, 0, 0, R(2));
    a.alu(Adc, true, 1, 1, R(12));
    a.mrs(2);
    a.alu(Eor, false, 2, 2, I(C));
    a.b(zero as i32);
    a.land_short(logic);
    a.alu(And, false, 2, 1, I(N));
    a.alu(Orr, false, 2, 2, I(C));
    a.b(zero as i32);

    a.land(small);
    a.tst(3, I(lazy::SMALL.into()));
    a.it(Cond::Ne, &[]);
    a.field(true, 1, 3, 8, 8);
    a.alu(And, false, 3, 3, I(15));
    // Both operands to the top.
    a.imm(2, 8);
    a.shift_by(Shift::Lsl, 2, 2, 12);
    a.alu(Rsb, false, 2, 2, I(32));
    a.shift_by(Shift::Lsl, 0, 0, 2);
    a.shift_by(Shift::Lsl, 1, 1, 2);
    a.cmp(3, I(lazy::ADD.into()));
    let add = a.b_if_short(Cond::Eq);
    a.it(Cond::Hi, &[]);
    a.imm(1, 0);
    a.cmp(0, R(1));
    a.bx(LR);
    a.land_short(add);
    a.cmn(0, R(1));
    a.mrs(2);
    a.alu(Eor, false, 2, 2, I(C));
    a.msr(2);
    a.bx(LR);

    a.land(bits);
    a.mem(Mem::Ldr, 0, CTX, AT_A);
    // SF and ZF are neighbours in both.
    a.shift(Shift::Lsl, false, 1, 0, 24);
    a.alu(And, false, 2, 1, I(N | Z));
    a.tst(0, I(CF as u32));
    a.it(Cond::Eq, &[]);
    a.alu(Orr, false, 2, 2, I(C));
    a.tst(0, I(OF as u32));
    a.it(Cond::Ne, &[]);
    a.alu(Orr, false, 2, 2, I(V));
    a.msr(2);
    a.bx(LR);
    a.land(out);
}

impl Context {
    pub const NEW: Context = {
        const NONE: Near = Near::new(0, 0, 0);
        Context {
            regs: [0; 13],
            pc: 0,
            why: 0,
            op: 0,
            a: [0; 2],
            b: [0; 2],
            m: [0; 2],
            scratch: [0; 2],
            high: 0,
            helpers: [0; HELPERS],
            writes: [NONE; WRITES],
            reads: [NONE; READS],
            jumps: [[0; 2]; JUMPS],
            jumps_high: 0,
        }
    };

    /// Forgets the pages at hand: what is in a slot belongs in another, so
    /// that no address finds it. (Not in the next one: an access across the
    /// end of the page before would. Nor in the partner.)
    pub fn forget(&mut self) {
        for slots in [&mut self.reads[..], &mut self.writes[..]] {
            let other = slots.len() / if PARTNERS { 4 } else { 2 };
            for (i, s) in slots.iter_mut().enumerate() {
                *s = Near::new((i ^ other) as u32 * 4096, 0, 0);
            }
        }
    }

    /// Forgets the jumps, the same way.
    pub fn forget_jumps(&mut self) {
        for (i, s) in self.jumps.iter_mut().enumerate() {
            *s = [i as u32 ^ 1, 0];
        }
    }

    /// Generated code goes on in the 4 GiB of `rip`.
    pub fn enter_at(&mut self, rip: u64) {
        self.high = (rip >> 32) as u32;
        if self.jumps_high != self.high {
            self.jumps_high = self.high;
            self.forget_jumps();
        }
    }

    /// The entry of `jumps` for an address.
    pub fn jump(rip: u64) -> usize {
        let low = rip as u32;
        (low ^ low >> 6) as usize % JUMPS
    }

    /// The status flags to where the interpreter has them.
    pub fn settle(&mut self, cpu: &mut Cpu) {
        let op = core::mem::take(&mut self.op);
        let f = &mut cpu.flags;
        let two = |v: [u32; 2]| u64::from(v[1]) << 32 | u64::from(v[0]);
        let size = 1u8 << (op >> 4 & 3);
        let (a, b) = if size == 8 {
            (two(self.a), two(self.b))
        } else {
            (self.a[0].into(), self.a[1].into())
        };
        let n = op >> 8 & 0xff;
        let code = op as u8 & 15;
        let b = if op as u8 & lazy::SMALL != 0 { i64::from(n as u8 as i8) as u64 } else { b };
        let b = b & mask(size);
        match code {
            lazy::NONE => {}
            lazy::SUB => f.set(Op::Sub, size, a, b, a.wrapping_sub(b)),
            lazy::ADD => f.set(Op::Add, size, a, b, a.wrapping_add(b)),
            lazy::LOGIC => f.set(Op::Logic, size, 0, 0, a),
            lazy::BITS => f.put_status(STATUS, self.a[0].into()),
            _ => {
                let bits = u32::from(size) * 8;
                let top = |v: u64| v >> (bits - 1) & 1 != 0;
                let (res, cf, of) = match code {
                    lazy::SHL => {
                        let (res, cf) = (a << n, a >> (bits - n) & 1 != 0);
                        (res, cf, top(res) != cf)
                    }
                    lazy::SHR => (a >> n, a >> (n - 1) & 1 != 0, top(a)),
                    lazy::SAR => {
                        let wide = if size == 8 { a as i64 } else { i64::from(a as i32) };
                        ((wide >> n) as u64, a >> (n - 1) & 1 != 0, false)
                    }
                    lazy::IMUL if size == 8 => {
                        let (res, over) = (a as i64).overflowing_mul(b as i64);
                        (res as u64, over, over)
                    }
                    lazy::IMUL => {
                        let full = i64::from(a as i32) * i64::from(b as i32);
                        let over = i64::from(full as i32) != full;
                        (full as u64, over, over)
                    }
                    _ => (a, b as u32 != 0, b as u32 != 0),
                };
                let res = res & mask(size);
                let mut v = parity(res);
                for (set, flag) in [(res == 0, ZF), (top(res), SF), (cf, CF), (of, OF)] {
                    v |= if set { flag } else { 0 };
                }
                f.put_status(STATUS, v);
            }
        }
        let since = op >> 16;
        if since != 0 {
            let size = 1u8 << (since >> 4 & 3);
            let a = if size == 8 { two(self.m) } else { self.m[0].into() };
            let cf = f.cf();
            if since as u8 & 3 == lazy::INC {
                f.set_carry(Op::Inc, size, a, 1, a.wrapping_add(1), cf);
            } else {
                f.set_carry(Op::Dec, size, a, 1, a.wrapping_sub(1), cf);
            }
        }
    }

    /// The flags in the form `FLAGS` knows.
    pub fn plain(&mut self, cpu: &mut Cpu) {
        self.settle(cpu);
        self.a[0] = cpu.flags.status() as u32;
        self.op = lazy::BITS.into();
    }
}
