//! What generated code and Rust share: `Context`, and the few pieces of
//! code every block uses (`Thunk`).
//!
//! Registers in generated code: r7 the `Cpu`, r8 the `Context`, r9 the
//! instructions left; r0 to r6 and r10 to r12 are the translator's to give
//! away, LR a value's for a moment. The guest's registers are in the `Cpu`
//! at every instruction's end: what a host register holds of them is a
//! copy.

use crate::t32::{Alu, Asm, Cond, LR, Mem, Op2, PC, Reg, Shift};
use core::mem::offset_of;
use x64emu::Cpu;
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

/// Slots for reads, and for writes.
pub const SLOTS: usize = 8;
/// The greatest displacement generated code adds to an offset in a page
/// (two ADDW): an empty slot's page (`Context::forget`) is out of reach.
pub const REACH: i32 = 2 * 4095;
/// The last offset in a page generated code uses: from there on 16 bytes
/// fit. (0xff8 is no immediate.)
pub const LIMIT: u32 = 0xff0;
pub const JUMPS: usize = 32;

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
    /// By the low bits of the page number of the address' register.
    pub reads: [Near; SLOTS],
    /// Pages of the program's own that hold no code.
    pub writes: [Near; SLOTS],
    /// The page RSP points to, to read and write. Never empty when
    /// generated code runs: unlike the others' its address is any.
    pub stack: Near,
    /// Where indirect jumps went: an address, and its code.
    pub jumps: [Near; JUMPS],
}

/// `Context::regs`' index of a register.
pub fn saved(r: Reg) -> usize {
    match r {
        0..=7 => r.into(),
        LR => 12,
        _ => usize::from(r) - 1,
    }
}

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
pub const AT_READS: u32 = at!(reads);
pub const AT_WRITES: u32 = at!(writes);
pub const AT_STACK: u32 = at!(stack);
const AT_JUMPS: u32 = at!(jumps);

/// Code every block uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Thunk {
    /// Called with the context: loads the registers and goes to `pc`.
    Enter,
    // The next four leave generated code. Behind the BL that led there is
    // what `translate` says.
    /// A branch whose target's code is not known.
    Link,
    /// A page not at hand.
    Miss,
    /// An instruction for the interpreter.
    Step,
    /// The instructions are spent.
    Stop,
    /// To the address in r0 and r1.
    Jump,
    /// The status flags as if the processor had compared: x86's conditions
    /// are then `translate::borrow`'s. r0 to r3 and r12 are lost. (It
    /// leaves for flags it does not know, and is tried again.)
    Flags,
}

impl Thunk {
    pub const ALL: [Thunk; 7] = [
        Thunk::Enter,
        Thunk::Link,
        Thunk::Miss,
        Thunk::Step,
        Thunk::Stop,
        Thunk::Jump,
        Thunk::Flags,
    ];
}

pub const COUNT: usize = Thunk::ALL.len();
/// Room for the thunks, in bytes.
pub const ROOM: usize = 384;

/// Writes the thunks: where each is.
pub fn thunks(a: &mut Asm<'_>) -> [u16; COUNT] {
    use Alu::*;
    use Op2::*;
    let mut at = [0; COUNT];

    at[Thunk::Enter as usize] = a.at as u16;
    a.push(0x4ff0);
    a.mov(CTX, 0);
    a.many(true, CTX, SAVED);
    a.mem(Mem::Ldr, PC, CTX, at!(pc));

    let back = a.at;
    a.mem(Mem::Str, 0, CTX, at!(why));
    a.pop(0x8ff0);
    let leave = |a: &mut Asm<'_>, why: Thunk| {
        a.many(false, CTX, SAVED);
        a.imm(0, why as u32);
        a.b(back as i32);
    };
    for why in [Thunk::Link, Thunk::Miss, Thunk::Step, Thunk::Stop] {
        at[why as usize] = a.at as u16;
        leave(a, why);
    }

    at[Thunk::Jump as usize] = a.at as u16;
    a.cmp(LEFT, I(0));
    let spent = a.b_if_short(Cond::Le);
    a.alu(Eor, false, 2, 0, S(0, Shift::Lsr, 5));
    a.alu(And, false, 2, 2, I(JUMPS as u32 - 1));
    a.alu(Add, false, 2, CTX, S(2, Shift::Lsl, 4));
    a.pair(true, 3, 12, 2, AT_JUMPS);
    a.cmp(3, R(0));
    a.it(Cond::Eq, &[]);
    a.cmp(12, R(1));
    let other = a.b_if_short(Cond::Ne);
    a.mem(Mem::Ldr, PC, 2, AT_JUMPS + 8);
    a.land_short(spent);
    a.land_short(other);
    leave(a, Thunk::Jump);

    at[Thunk::Flags as usize] = a.at as u16;
    flags(a);
    leave(a, Thunk::Flags);
    at
}

/// `Thunk::Flags` but for its way out, which follows.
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
    a.field(false, 12, 3, 4, 2);
    a.alu(And, false, 3, 3, I(15));
    a.cmp(3, I(lazy::BITS.into()));
    let bits = a.b_if(Cond::Eq);
    a.pair(true, 0, 1, CTX, AT_A);
    a.cmp(12, I(3));
    let small = a.b_if_short(Cond::Ne);
    a.pair(true, 2, 12, CTX, AT_B);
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

    a.land_short(small);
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
            reads: [NONE; SLOTS],
            writes: [NONE; SLOTS],
            stack: NONE,
            jumps: [NONE; JUMPS],
        }
    };

    /// Forgets the pages at hand. An empty slot has a page that no access
    /// through it reaches: its number is off by half the slots, and more
    /// than `REACH` lies between.
    pub fn forget(&mut self) {
        for slots in [&mut self.reads, &mut self.writes] {
            for (i, n) in slots.iter_mut().enumerate() {
                *n = Near::new(((i + SLOTS / 2) % SLOTS) as u32 * 4096, 0, 0);
            }
        }
        self.stack.host = 0;
    }

    /// Forgets the jumps; an empty entry leads to `miss`, whatever jumps.
    pub fn forget_jumps(&mut self, miss: u32) {
        self.jumps = [Near::new(0, 0, miss); JUMPS];
    }

    /// The entry of `jumps` for an address.
    pub fn jump(rip: u64) -> usize {
        let low = rip as u32;
        (low ^ low >> 5) as usize % JUMPS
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

    /// The flags in the form `Thunk::Flags` knows.
    pub fn plain(&mut self, cpu: &mut Cpu) {
        self.settle(cpu);
        self.a[0] = cpu.flags.status() as u32;
        self.op = lazy::BITS.into();
    }
}
