//! A block of x86-64 instructions, decoded for the interpreter
//! (`x64emu::fast`), to Thumb-2.
//!
//! A block runs from its first instruction to one that always goes
//! elsewhere; a conditional jump not taken stays in it. What a guest
//! instruction leaves in the guest's registers is written to the `Cpu` at
//! once; host registers keep copies of it (`T::at`), so that the next
//! instructions need not load it. The status flags are kept as what they
//! come from (`Pend`): a condition is worked out from the operands, and
//! where code leaves the block they are written to the context, by code
//! that runs only then. Flags nobody can see are not kept at all
//! (`needs`).
//!
//! A memory access is a call of a thunk (`context::access`) with a few
//! halfwords behind it: the code has to be small rather than fast, for
//! what does not fit in the free frames is translated again and again. The
//! thunk finds the page among those at hand; what is not plainly right
//! leaves the block with everything as it was before the instruction, and
//! Rust decides.
//!
//! **A block in memory**: a header of 16 bytes, the code, then where each
//! way out is, 2 bytes each from the block's start (bit 0: a FAR one). A way out is (forward)
//! BL LINK and (back) NOP.W and BL LINK; once the target has a block, B.W
//! and BGT.W lead there instead of the first. Behind the BL is the target
//! (`context::LINK`, `context::FAR`). Behind BL STEP are two halfwords: bits
//! 0-11 how far the block's start is behind them, in halfwords, 12-15 the
//! instruction's length (0: do not come back); and bits 0-5 the
//! instructions done since the count was last taken off r9, 6-15 the
//! instruction's place from the block's first.
//!
//! What a thunk that leaves does not tell (where the program is, what its
//! status flags come from) is worked out by translating the block once
//! more, up to there (`Until`): the same instructions make the same code.

use crate::context::{
    AT_A, AT_B, AT_M, AT_OP, Access, COUNT, CPU, CTX, Context, FAR, FLAGS, FROM_INT, Form, JUMP,
    LEFT, LINK, LOST, POP, PUSH, PUSH_NEXT, PUSH_PAIR, RET, SINGLE, SINGLE_M, STEP, TO_INT, Thunk,
    access, lazy, saved,
};
#[cfg(feature = "doubles")]
use crate::context::{
    COMPARE_D, DOUBLE, FROM_INT_D, FROM_INT_DM, FROM_INT_M, TO_INT_D, VECTOR, VECTOR_M,
};
use crate::t32::{Alu, Asm, Cond, LR, Mem, Op2, Reg, Shift, modified};
use core::mem::offset_of;
use x64emu::Cpu;
use x64emu::cpu::{RAX, RBP, RCX, RDX, RSP};
#[cfg(feature = "doubles")]
use x64emu::double;
use x64emu::fast::{
    BASE_GS, BASE_RIP, Decoded, Fields, INDEX_NONE, Kind, SX1, SX4, TO8, WIDE, ZX1, ZX2,
};
use x64emu::single;

pub const HEADER: usize = 16;
/// Instructions in a block at most (a point has 6 bits for them).
pub const LONGEST: usize = 48;
/// Branches out of a block's path at most.
pub const SITES: usize = 72;

const NONE: Reg = 0xff;
/// The registers given away, the first ones first: those that no thunk
/// changes and that have short encodings.
const POOL: [Reg; 10] = [4, 5, 6, 3, 2, 1, 0, 11, 10, 12];

/// Status flags not yet written anywhere.
#[derive(Clone, Copy, Debug)]
pub struct Pend {
    /// `lazy`'s, plus `SINCE` for INC and DEC; or one of the next two.
    code: u8,
    /// log2 of the operand size.
    size: u8,
    a: [Reg; 2],
    /// NONE: `imm`.
    b: [Reg; 2],
    /// The result, if registers still have it.
    r: [Reg; 2],
    imm: i32,
    n: u8,
}

/// Where a translation ends early, and what holds there.
#[derive(Clone, Copy, Debug)]
pub struct Until {
    /// Behind a BL, from the block's start.
    pub at: usize,
    /// The instructions done, and the place of the one at work.
    pub found: Option<(u16, u16, Pend)>,
}

/// They are in the context.
const WRITTEN: u8 = 0xfe;
/// Nobody will see them.
const DEAD: u8 = 0xff;
const SINCE: u8 = 0x10;

impl Pend {
    const fn state(code: u8) -> Self {
        Pend { code, size: 0, a: [NONE; 2], b: [NONE; 2], r: [NONE; 2], imm: 0, n: 0 }
    }
    fn regs(&self) -> [Reg; 4] {
        [self.a[0], self.a[1], self.b[0], self.b[1]]
    }

    /// What `T::save` writes, at once: `regs` are the processor's.
    pub fn keep(&self, ctx: &mut Context) {
        if self.code >= WRITTEN {
            return;
        }
        let of = |r: Reg| if r == NONE { 0 } else { ctx.regs[saved(r)] };
        let [a, b, c, d] = self.regs().map(of);
        if self.code & SINCE != 0 {
            ctx.m = [a, b];
            ctx.op = ctx.op & 0xffff | u32::from(self.code & 3 | self.size << 4) << 16;
            return;
        }
        ctx.op = u32::from(self.code | self.size << 4) | u32::from(self.n) << 8;
        let (c, d) =
            if self.b[0] == NONE { (self.imm as u32, (self.imm >> 31) as u32) } else { (c, d) };
        if self.size == 3 {
            (ctx.a, ctx.b) = ([a, b], [c, d]);
        } else {
            ctx.a = [a, c];
        }
    }

    fn pins(&self) -> u16 {
        let bit = |r: Reg| if r == NONE { 0 } else { 1 << r };
        self.regs().map(bit).iter().fold(0, |all, r| all | r)
    }
}

/// A branch to code behind the block's path.
#[derive(Clone, Copy, Debug)]
pub struct Site {
    at: u16,
    /// Bit 15: an instruction for the interpreter; else the instructions
    /// done, the target `value`.
    what: u16,
    place: u16,
    value: u32,
    flags: Pend,
}

impl Site {
    pub const EMPTY: Site = Site { at: 0, what: 0, place: 0, value: 0, flags: Pend::state(DEAD) };
}

const ODD: u16 = 1 << 15;
/// NOP.W, where a branch may come.
pub const NOP: [u16; 2] = [0xf3af, 0x8000];

/// Room for a translation, too large for a small stack.
pub struct Scratch {
    pub code: [Decoded; LONGEST],
    pub sites: [Site; SITES],
    /// The last 4 bytes of the instructions whose immediate is not in
    /// `code` (`is_wide`), one after the other.
    pub wide: [u32; WIDES],
}

/// Such instructions in a block at most.
pub const WIDES: usize = 8;

/// The immediate, or its upper half, is the instruction's last 4 bytes.
pub fn is_wide(d: &Fields) -> bool {
    use Kind::*;
    d.kind == MovRI64
        || matches!(d.kind, AluMI4 | AluMI8 | MovMI4 | MovMI8 | TestMI4) && d.small() == WIDE
}

impl Scratch {
    pub const NEW: Scratch =
        Scratch { code: [Decoded::EMPTY; LONGEST], sites: [Site::EMPTY; SITES], wide: [0; WIDES] };
}

/// An operand that may be a constant.
#[derive(Clone, Copy)]
enum Val {
    R(Reg),
    I(u32),
}

/// The condition after a comparison (C: no borrow) for x86's.
pub fn borrow(cc: u8) -> Cond {
    use Cond::*;
    // P and NP are no condition here.
    [Vs, Vc, Lo, Hs, Eq, Ne, Ls, Hi, Mi, Pl, Eq, Ne, Lt, Ge, Le, Gt][usize::from(cc & 15)]
}

const fn half(guest: usize, high: usize) -> usize {
    guest * 2 + high
}

/// What the instructions `code` do with the status flags: which of them
/// leave flags somebody may see, and which are the interpreter's.
/// (Bit i: instruction i.)
fn needs(code: &[Decoded]) -> (u64, u64) {
    let (mut seen, mut steps) = (0u64, 0u64);
    // Whoever comes after the block may look.
    let mut need = true;
    for (i, d) in code.iter().enumerate().rev() {
        let d = d.fields();
        if need {
            seen |= 1 << i;
        }
        if !native(&d, need) {
            steps |= 1 << i;
            need = true;
            continue;
        }
        need = match effect(&d) {
            _ if leaves(&d) => true,
            Effect::None => need,
            Effect::Sets => false,
            // INC keeps CF, which is a look only if anybody looks later.
            Effect::Part => need,
            Effect::Reads => true,
        };
    }
    (seen, steps)
}

enum Effect {
    None,
    /// All status flags, whatever they were.
    Sets,
    /// Some of them, or maybe none.
    Part,
    Reads,
}

fn effect(d: &Fields) -> Effect {
    use Kind::*;
    let count = |bits: i32| d.value & (bits - 1);
    match d.kind {
        AluRR4 | AluRR8 | AluRI4 | AluRI8 | AluRM4 | AluRM8 | AluMR4 | AluMR8 | AluMI4 | AluMI8
        | AluRRN | AluRIN | AluRMN | AluMRN | AluMIN => {
            if matches!(d.op() & 7, 2 | 3) {
                Effect::Reads
            } else {
                Effect::Sets
            }
        }
        TestRR4 | TestRR8 | TestRRN | TestRI4 | TestRI8 | TestRIN | TestMI4 | TestMIN | ImulRR4
        | ImulRR8 | ImulRM4 | ImulRM8 | ImulRI4 | ImulRI8 | XaddMR4 | XaddMR8 | CmpxchgMR4
        | CmpxchgMR8 => Effect::Sets,
        UnaryR4 | UnaryR8 | UnaryM4 | UnaryM8 => match d.op() {
            0 | 1 => Effect::Part,
            2 => Effect::None,
            _ => Effect::Sets,
        },
        ShiftRI4 if count(32) == 0 => Effect::None,
        ShiftRI8 if count(64) == 0 => Effect::None,
        ShiftRI4 | ShiftRI8 if d.op() >= 4 => Effect::Sets,
        ShiftRI4 | ShiftRI8 | ShiftRC4 | ShiftRC8 => Effect::Part,
        // DIV leaves them alone here, but may be the interpreter's.
        MulDivR4 | MulDivR8 => {
            if d.op() < 6 {
                Effect::Sets
            } else {
                Effect::Reads
            }
        }
        Jcc | SetR | SetM | CmovR4 | CmovR8 | CmovM4 | CmovM8 | BtRR4 | BtRR8 | BtRI4 | BtRI8 => {
            Effect::Reads
        }
        SingleXX | SingleXM if d.op() == single::COMPARE => Effect::Sets,
        #[cfg(feature = "doubles")]
        DoubleXX | DoubleXM if d.op() == double::COMPARE => Effect::Sets,
        _ => Effect::None,
    }
}

/// The instruction may leave the block before anything is done.
fn leaves(d: &Fields) -> bool {
    use Kind::*;
    #[cfg(feature = "doubles")]
    if matches!(d.kind, DoubleXX | DoubleXM | DoubleXR | DoubleXI | DoubleRX)
        || matches!(d.kind, Vector | MovLM | MovHM | MovMH)
        || matches!(d.kind, LogicXM | ShuffleM | VectorM | SingleXI)
    {
        return true;
    }
    matches!(
        d.kind,
        AluRM4
            | AluRM8
            | AluMR4
            | AluMR8
            | AluMI4
            | AluMI8
            | AluRMN
            | AluMRN
            | AluMIN
            | MovRM4
            | MovRM8
            | MovMR4
            | MovMR8
            | MovMI4
            | MovMI8
            | MovRMN
            | MovMRN
            | MovMIN
            | ExtendM
            | PushR
            | PushI
            | PushM
            | PopR
            | Leave
            | JmpM
            | Call
            | CallR
            | CallM
            | Ret
            | UnaryM4
            | UnaryM8
            | TestMI4
            | TestMIN
            | ImulRM4
            | ImulRM8
            | SetM
            | CmovM4
            | CmovM8
            | XchgMR4
            | XchgMR8
            | XaddMR4
            | XaddMR8
            | CmpxchgMR4
            | CmpxchgMR8
            | MovXM
            | MovXMA
            | MovMX
            | MovMXA
            | MovXM4
            | MovXM8
            | MovMX4
            | MovMX8
            | SingleXX
            | SingleXM
            | SingleXR
            | SingleRX
    )
}

/// Whether there is code for the instruction, given that somebody may see
/// the flags it leaves.
fn native(d: &Fields, need: bool) -> bool {
    use Kind::*;
    match d.kind {
        Slow | Movs | Stos | Cmpxchg16 | BtRR4 | BtRR8 | BtRI4 | BtRI8 => false,
        AluRR4 | AluRR8 | AluRI4 | AluRI8 | AluRM4 | AluRM8 => !need || !matches!(d.op(), 2 | 3),
        AluMR4 | AluMR8 | AluMI4 | AluMI8 | AluRRN | AluRIN | AluRMN | AluMRN | AluMIN => {
            !matches!(d.op() & 7, 2 | 3)
        }
        // Rotations, and of 8 bytes by CL.
        ShiftRI4 | ShiftRI8 if d.op() < 4 => !need,
        ShiftRC4 if d.op() < 4 => !need,
        ShiftRC8 => d.op() >= 4,
        MulDivR4 => true,
        MulDivR8 => d.op() == 4,
        // Parity is worked out by the interpreter.
        Jcc | SetR | SetM | CmovR4 | CmovR8 | CmovM4 | CmovM8 => d.op() >> 1 != 5,
        _ => true,
    }
}

/// Where the thunks are, and the first of them from the block's start.
pub struct Thunks<'a> {
    pub at: &'a [u16; COUNT],
    pub from: i32,
    /// Where an exit leads further than this from the block's start it is
    /// a FAR: `i16::MAX`, less in tests.
    pub near: i32,
}

pub struct T<'a> {
    a: Asm<'a>,
    rip: u64,
    thunks: Thunks<'a>,
    until: Option<&'a mut Until>,
    sites: &'a mut [Site; SITES],
    wide: core::slice::Iter<'a, u32>,
    count: usize,
    /// The register with a half of a guest register (`half`).
    at: [Reg; 32],
    /// The halves a register has.
    held: [u32; 13],
    /// Halves known to be 0.
    zeros: u32,
    /// The register that is 0.
    zero: Reg,
    age: [u16; 13],
    clock: u16,
    /// Registers this instruction uses, and those `flags` does.
    lock: u16,
    pins: u16,
    flags: Pend,
    /// Instructions done since the block began; the current one's place.
    done: u16,
    place: u16,
    exits: [u16; SITES + 1],
    links: usize,
}

/// What `translate` made.
pub struct Made {
    /// Bytes, `HEADER` and exits included.
    pub len: usize,
    pub exits: usize,
}

/// Translates `code`, whose first instruction is at `rip`, into `buf`,
/// behind room for the header. None: it does not fit, or `until` was come
/// to (and nothing is written).
pub fn translate(
    buf: &mut [u8],
    rip: u64,
    code: &[Decoded],
    wide: &[u32; WIDES],
    sites: &mut [Site; SITES],
    thunks: Thunks<'_>,
    until: Option<&mut Until>,
) -> Option<Made> {
    let mut a = Asm::new(buf);
    a.dry = until.is_some();
    a.at = HEADER;
    let mut t = T {
        a,
        rip,
        thunks,
        until,
        sites,
        wide: wide.iter(),
        count: 0,
        at: [NONE; 32],
        held: [0; 13],
        zeros: 0,
        zero: NONE,
        age: [0; 13],
        clock: 0,
        lock: 0,
        pins: 0,
        flags: Pend::state(WRITTEN),
        done: 0,
        place: 0,
        exits: [0; SITES + 1],
        links: 0,
    };
    let (seen, steps) = needs(code);
    let mut on = true;
    for (i, d) in code.iter().enumerate() {
        let d = d.fields();
        t.lock = 0;
        t.a.keep = false;
        if steps >> i & 1 != 0 {
            if is_wide(&d) {
                t.wide.next();
            }
            t.step(&d);
        } else {
            on = t.one(&d, seen >> i & 1 != 0);
        }
        t.place += u16::from(d.len);
        if t.a.bad {
            return None;
        }
    }
    if on {
        // (On, not back: `exit` compares with where the way out is.)
        let next = (rip as u32).wrapping_add(t.place.into());
        t.place = t.place.saturating_sub(1);
        t.exit(next, t.done, t.flags);
    }
    t.finish()
}

impl<'a> T<'a> {
    // --- Registers -------------------------------------------------------------

    fn alloc(&mut self) -> Reg {
        loop {
            let taken = self.lock | self.pins;
            let free = |r: &&Reg| taken >> **r & 1 == 0;
            let empty = |r: &&Reg| self.held[usize::from(**r)] == 0 && **r != self.zero;
            let age = |r: &&Reg| self.age[usize::from(**r)];
            let found = POOL.iter().filter(free).find(empty);
            if let Some(&r) = found.or_else(|| POOL.iter().filter(free).min_by_key(age)) {
                self.drop(r);
                self.lock |= 1 << r;
                return r;
            }
            if self.pins == 0 {
                self.a.bad = true;
                return 0;
            }
            self.write_flags();
        }
    }

    /// A register's contents are to go.
    fn drop(&mut self, r: Reg) {
        let mut held = core::mem::take(&mut self.held[usize::from(r)]);
        while held != 0 {
            self.at[held.trailing_zeros() as usize] = NONE;
            held &= held - 1;
        }
        if self.zero == r {
            self.zero = NONE;
        }
        if self.flags.r.contains(&r) {
            self.flags.r = [NONE; 2];
        }
    }

    fn lose(&mut self, which: u16) {
        for r in POOL {
            if which >> r & 1 != 0 {
                self.drop(r);
            }
        }
    }

    fn touch(&mut self, r: Reg) -> Reg {
        self.clock += 1;
        self.age[usize::from(r)] = self.clock;
        self.lock |= 1 << r;
        r
    }

    fn zero(&mut self) -> Reg {
        if self.zero == NONE {
            let r = self.alloc();
            self.a.imm(r, 0);
            self.zero = r;
        }
        self.touch(self.zero)
    }

    fn is_zero(&self, h: usize) -> bool {
        self.zeros >> h & 1 != 0
    }

    /// A register with half `h`.
    fn half(&mut self, h: usize) -> Reg {
        if self.is_zero(h) {
            return self.zero();
        }
        if self.at[h] == NONE {
            let r = self.alloc();
            self.a.mem(Mem::Ldr, r, CPU, h as u32 * 4);
            self.has(r, h);
        }
        self.touch(self.at[h])
    }

    fn has(&mut self, r: Reg, h: usize) {
        self.at[h] = r;
        self.held[usize::from(r)] |= 1 << h;
    }

    /// Both halves of a guest register.
    fn both(&mut self, g: usize) -> [Reg; 2] {
        let (l, h) = (half(g, 0), half(g, 1));
        if self.at[l] == NONE && self.at[h] == NONE && self.zeros >> l & 3 == 0 {
            let (a, b) = (self.alloc(), self.alloc());
            self.a.pair(true, a, b, CPU, l as u32 * 4);
            self.has(a, l);
            self.has(b, h);
        }
        // Locked before the other's load may look for a register.
        if self.at[l] != NONE {
            self.touch(self.at[l]);
        }
        if self.at[h] != NONE {
            self.touch(self.at[h]);
        }
        [self.half(l), self.half(h)]
    }

    fn val(&mut self, h: usize) -> Val {
        if self.is_zero(h) { Val::I(0) } else { Val::R(self.half(h)) }
    }

    /// Both halves; `regs`: in registers whatever they are.
    fn vals(&mut self, g: usize, regs: bool) -> [Val; 2] {
        if regs {
            return self.both(g).map(Val::R);
        }
        if self.zeros >> half(g, 0) & 3 == 0 {
            return self.both(g).map(Val::R);
        }
        [self.val(half(g, 0)), self.val(half(g, 1))]
    }

    /// A register for half `h`'s new value: the one that has the old one,
    /// if nothing else needs that.
    fn dest(&mut self, h: usize) -> Reg {
        let r = self.at[h];
        if r != NONE && self.held[usize::from(r)] == 1 << h && self.pins >> r & 1 == 0 {
            if self.flags.r.contains(&r) {
                self.flags.r = [NONE; 2];
            }
            return self.touch(r);
        }
        self.alloc()
    }

    /// Half `h` is in `r` from now on (None: it is 0).
    fn moved(&mut self, h: usize, r: Option<Reg>) {
        let old = self.at[h];
        if old != NONE {
            self.held[usize::from(old)] &= !(1 << h);
            self.at[h] = NONE;
        }
        self.zeros &= !(1 << h);
        match r {
            Some(r) if r != self.zero => self.has(r, h),
            _ => self.zeros |= 1 << h,
        }
    }

    /// A guest register's new value.
    fn set(&mut self, g: usize, v: [Option<Reg>; 2]) {
        let (l, h) = (half(g, 0), half(g, 1));
        match v {
            [Some(lo), None] if self.is_zero(h) => {
                self.a.mem(Mem::Str, lo, CPU, l as u32 * 4);
            }
            _ => {
                let v = v.map(|v| v.unwrap_or_else(|| self.zero()));
                self.a.pair(false, v[0], v[1], CPU, l as u32 * 4);
            }
        }
        self.moved(l, v[0]);
        self.moved(h, v[1]);
    }

    /// The low 1 or 2 bytes of a guest register.
    fn set_n(&mut self, g: usize, v: Reg, wide: bool) {
        let l = half(g, 0);
        self.a.mem(if wide { Mem::Strh } else { Mem::Strb }, v, CPU, l as u32 * 4);
        let r = self.at[l];
        if r != NONE && r != v && self.held[usize::from(r)] == 1 << l && self.pins >> r & 1 == 0 {
            if self.flags.r.contains(&r) {
                self.flags.r = [NONE; 2];
            }
            self.a.insert(r, v, 0, if wide { 16 } else { 8 });
        } else {
            // (Known zeros are none any more.)
            self.moved(l, None);
            self.zeros &= !(1 << l);
        }
    }

    /// The low 1 or 2 bytes of a guest register, zeros above.
    fn get_n(&mut self, g: usize, wide: bool) -> Reg {
        let s = self.half(half(g, 0));
        let r = self.alloc();
        self.a.extend(false, wide, r, s);
        r
    }

    // --- Arithmetic --------------------------------------------------------------

    /// A constant for `op`, in LR if it must be.
    fn op2(&mut self, v: Val) -> Op2 {
        match v {
            Val::R(r) => Op2::R(r),
            Val::I(v) if modified(v).is_some() => Op2::I(v),
            Val::I(v) => {
                self.a.imm(LR, v);
                Op2::R(LR)
            }
        }
    }

    /// `op`, with the operation that does the same with another constant
    /// where that spares one.
    fn alu(&mut self, op: Alu, s: bool, d: Reg, a: Reg, v: Val) {
        let (op, v) = match (op, v) {
            (_, Val::R(_)) => (op, v),
            (_, Val::I(i)) if modified(i).is_some() => (op, v),
            (Alu::Add, Val::I(i)) if modified(i.wrapping_neg()).is_some() => {
                (Alu::Sub, Val::I(i.wrapping_neg()))
            }
            (Alu::Sub, Val::I(i)) if modified(i.wrapping_neg()).is_some() => {
                (Alu::Add, Val::I(i.wrapping_neg()))
            }
            (Alu::And, Val::I(i)) if modified(!i).is_some() => (Alu::Bic, Val::I(!i)),
            (Alu::Orr, Val::I(i)) if modified(!i).is_some() => (Alu::Orn, Val::I(!i)),
            _ => (op, v),
        };
        let b = self.op2(v);
        self.a.alu(op, s, d, a, b);
    }

    fn cmp(&mut self, a: Reg, v: Val) {
        match v {
            Val::I(i) if modified(i).is_none() && modified(i.wrapping_neg()).is_some() => {
                self.a.cmn(a, Op2::I(i.wrapping_neg()));
            }
            _ => {
                let b = self.op2(v);
                self.a.cmp(a, b);
            }
        }
    }

    /// `d = a + v` of 64 bits, the flags lost.
    fn add_const(&mut self, d: [Reg; 2], a: [Reg; 2], v: i32) {
        self.alu(Alu::Add, true, d[0], a[0], Val::I(v as u32));
        self.a.alu(Alu::Adc, false, d[1], a[1], Op2::I((v >> 31) as u32));
    }

    /// ADD, OR, AND, SUB, XOR or CMP, and the flags if `need`. The
    /// operands of 1 and 2 bytes have zeros above, as the result has.
    /// `to`: the guest register it is for. None: CMP.
    fn arith(
        &mut self,
        op: u32,
        size: u8,
        a: [Reg; 2],
        b: [Val; 2],
        need: bool,
        to: Option<usize>,
    ) -> Option<[Option<Reg>; 2]> {
        let code = match op {
            0 => lazy::ADD,
            5 | 7 => lazy::SUB,
            _ => lazy::LOGIC,
        };
        self.pend(Pend::state(DEAD));
        if need && code != lazy::LOGIC {
            let (b, imm) = match b {
                [Val::R(l), Val::R(h)] => ([l, h], 0),
                [Val::R(l), _] => ([l, NONE], 0),
                [Val::I(i), _] => ([NONE; 2], i as i32),
            };
            let a = if size == 3 { a } else { [a[0], NONE] };
            self.pend(Pend { code, size, a, b, imm, ..Pend::state(code) });
        }
        if op == 7 {
            return None;
        }
        let dest = |t: &mut Self, h: usize| match to {
            Some(g) => t.dest(half(g, h)),
            None => t.alloc(),
        };
        let d0 = dest(self, 0);
        let op = match op {
            0 => Alu::Add,
            1 => Alu::Orr,
            4 => Alu::And,
            5 => Alu::Sub,
            _ => Alu::Eor,
        };
        let sums = matches!(op, Alu::Add | Alu::Sub);
        let mut r = [Some(d0), None];
        self.alu(op, size == 3 && sums, d0, a[0], b[0]);
        if size == 3 {
            // `d0` may be new, and an allocation keeps the carry.
            self.a.keep = true;
            let d1 = dest(self, 1);
            match (op, b[1]) {
                (Alu::Add, b) => {
                    let b = self.op2(b);
                    self.a.alu(Alu::Adc, false, d1, a[1], b);
                }
                (Alu::Sub, b) => {
                    let b = self.op2(b);
                    self.a.alu(Alu::Sbc, false, d1, a[1], b);
                }
                (Alu::And, Val::I(0)) => r[1] = None,
                _ => self.alu(op, false, d1, a[1], b[1]),
            }
            self.a.keep = false;
            if !matches!((op, b[1]), (Alu::And, Val::I(0))) {
                r[1] = Some(d1);
            }
        } else if size < 2 && sums {
            self.a.extend(false, size == 1, d0, d0);
        }
        if need {
            let regs = [d0, if size < 3 { NONE } else { r[1].unwrap_or_else(|| self.zero()) }];
            if code == lazy::LOGIC {
                self.pend(Pend { code, size, a: regs, r: regs, ..Pend::state(code) });
            } else if self.flags.code == code {
                self.flags.r = regs;
            }
        }
        Some(r)
    }

    /// The flags of an AND that nothing keeps the result of.
    fn test(&mut self, size: u8, a: [Reg; 2], b: [Val; 2], same: bool, need: bool) {
        if !need {
            return self.pend(Pend::state(DEAD));
        }
        if same {
            let a = if size == 3 { a } else { [a[0], NONE] };
            self.pend(Pend { code: lazy::LOGIC, size, a, r: a, ..Pend::state(0) });
            return;
        }
        self.arith(4, size, a, b, true, None);
    }

    // --- Flags ---------------------------------------------------------------------

    fn pend(&mut self, p: Pend) {
        self.flags = p;
        self.pins = p.pins();
    }

    /// Code that writes `p` to the context; it changes LR alone.
    fn save(&mut self, p: Pend) {
        if p.code >= WRITTEN {
            return;
        }
        let keep = core::mem::replace(&mut self.a.keep, true);
        let long = p.size == 3;
        let store = |t: &mut Self, v: Val, at: u32| match v {
            Val::R(r) => t.a.mem(Mem::Str, r, CTX, at),
            Val::I(i) => {
                t.a.imm(LR, i);
                t.a.mem(Mem::Str, LR, CTX, at);
            }
        };
        if p.code & SINCE != 0 {
            if long {
                self.a.pair(false, p.a[0], p.a[1], CTX, AT_M);
            } else {
                self.a.mem(Mem::Str, p.a[0], CTX, AT_M);
            }
            self.a.imm(LR, u32::from(p.code & 3 | p.size << 4));
            self.a.mem(Mem::Strh, LR, CTX, AT_OP + 2);
            self.a.keep = keep;
            return;
        }
        let mut two = matches!(p.code, lazy::SUB | lazy::ADD | lazy::IMUL | lazy::OVER);
        let mut op = u32::from(p.code | p.size << 4) | u32::from(p.n) << 8;
        if two && p.b[0] == NONE && i8::try_from(p.imm).is_ok() {
            op |= u32::from(lazy::SMALL) | (p.imm as u32 & 0xff) << 8;
            two = false;
        }
        if long {
            self.a.pair(false, p.a[0], p.a[1], CTX, AT_A);
            if two && p.b[0] == NONE {
                store(self, Val::I(p.imm as u32), AT_B);
                if p.imm < 0 {
                    self.a.imm(LR, u32::MAX);
                } else if p.imm != 0 {
                    self.a.imm(LR, 0);
                }
                self.a.mem(Mem::Str, LR, CTX, AT_B + 4);
            } else if two && p.b[1] == NONE {
                store(self, Val::R(p.b[0]), AT_B);
            } else if two {
                self.a.pair(false, p.b[0], p.b[1], CTX, AT_B);
            }
        } else if two && p.b[0] != NONE {
            self.a.pair(false, p.a[0], p.b[0], CTX, AT_A);
        } else if two {
            self.a.imm(LR, p.imm as u32);
            self.a.pair(false, p.a[0], LR, CTX, AT_A);
        } else {
            self.a.mem(Mem::Str, p.a[0], CTX, AT_A);
        }
        self.a.imm(LR, op);
        self.a.mem(Mem::Str, LR, CTX, AT_OP);
        self.a.keep = keep;
    }

    fn write_flags(&mut self) {
        let p = self.flags;
        if p.code < WRITTEN {
            self.save(p);
            self.pend(Pend::state(WRITTEN));
        }
    }

    /// Whether `cond` would call `FLAGS`. `r`: registers have the flags'
    /// result.
    fn far(&self, cc: u8, r: bool) -> bool {
        let p = &self.flags;
        let carry = matches!(cc >> 1, 1 | 3);
        let zero = cc >> 1 == 2;
        match p.code {
            lazy::SUB | lazy::LOGIC => false,
            // CF and OF are not the result's.
            _ if zero && r => false,
            lazy::ADD if p.size == 2 => cc >> 1 == 3,
            lazy::ADD if p.size == 3 => matches!(cc >> 1, 2 | 3 | 7),
            _ => {
                let since = p.code == lazy::INC | SINCE || p.code == lazy::DEC | SINCE;
                !(since && !carry && (p.size == 2 || cc >> 1 != 7 && !zero))
            }
        }
    }

    /// Works out an x86 condition (not parity). Only LR is changed, unless
    /// `far` says otherwise.
    fn cond(&mut self, cc: u8) -> Cond {
        let p = self.flags;
        let zero = cc >> 1 == 2;
        if self.far(cc, p.r[0] != NONE) {
            self.write_flags();
            self.call(FLAGS, &[]);
            return borrow(cc);
        }
        if zero && p.r[0] != NONE {
            if p.size < 3 || p.r[1] == self.zero {
                self.a.cmp(p.r[0], Op2::I(0));
            } else {
                self.a.alu(Alu::Orr, true, LR, p.r[0], Op2::R(p.r[1]));
            }
            return borrow(cc);
        }
        let imm = |v: i32| [Val::I(v as u32), Val::I((v >> 31) as u32)];
        let b = match p.code {
            lazy::LOGIC => imm(0),
            _ if p.code & SINCE != 0 => imm(1),
            _ if p.b[0] == NONE => imm(p.imm),
            _ => p.b.map(Val::R),
        };
        if p.code == lazy::ADD || p.code == lazy::INC | SINCE {
            if p.size == 2 {
                self.alu(Alu::Add, true, LR, p.a[0], b[0]);
            } else {
                self.alu(Alu::Add, true, LR, p.a[0], b[0]);
                let b = self.op2(b[1]);
                self.a.alu(Alu::Adc, true, LR, p.a[1], b);
            }
            // A carry, not a borrow.
            return match borrow(cc) {
                Cond::Lo => Cond::Hs,
                Cond::Hs => Cond::Lo,
                c => c,
            };
        }
        self.compare(p.size, p.a, b, cc)
    }

    /// Compares; the condition for x86's.
    fn compare(&mut self, size: u8, a: [Reg; 2], b: [Val; 2], cc: u8) -> Cond {
        let c = borrow(cc);
        if size == 2 || size < 2 && matches!(cc >> 1, 1..=3) {
            self.cmp(a[0], b[0]);
            return c;
        }
        if size < 2 {
            // The signs to the top.
            let by = if size == 1 { 16 } else { 24 };
            match b[0] {
                Val::R(r) => {
                    self.a.shift(Shift::Lsl, false, LR, a[0], by);
                    self.a.cmp(LR, Op2::S(r, Shift::Lsl, by));
                }
                Val::I(i) => {
                    if modified(i << by).is_some() {
                        self.a.shift(Shift::Lsl, false, LR, a[0], by);
                        self.a.cmp(LR, Op2::I(i << by));
                    } else {
                        // The other way round, the condition too.
                        self.a.imm(LR, i << by);
                        self.a.cmp(LR, Op2::S(a[0], Shift::Lsl, by));
                        return self.turned(cc, a[0], by);
                    }
                }
            }
            return c;
        }
        match cc >> 1 {
            2 => {
                if matches!(b, [Val::I(0), Val::I(0)]) {
                    if a[1] == self.zero {
                        self.a.cmp(a[0], Op2::I(0));
                    } else {
                        self.a.alu(Alu::Orr, true, LR, a[0], Op2::R(a[1]));
                    }
                    return c;
                }
                // LR may be the first comparison's constant only.
                self.cmp(a[0], b[0]);
                self.a.it(Cond::Eq, &[]);
                let b = self.op2(b[1]);
                self.a.cmp(a[1], b);
                c
            }
            // Of a - b the sign, the borrow and the overflow are at hand;
            // where equality counts, b - a's.
            3 | 7 => {
                let [Val::R(l), Val::R(h)] = b else { return self.compare_most(a, b, cc) };
                self.a.cmp(l, Op2::R(a[0]));
                self.a.alu(Alu::Sbc, true, LR, h, Op2::R(a[1]));
                [Cond::Hs, Cond::Lo, Cond::Ge, Cond::Lt][usize::from(cc >> 2 & 2 | cc & 1)]
            }
            1 | 6 if matches!(b, [Val::I(0), Val::I(0)]) => {
                // Nothing is below 0; less is negative.
                self.a.cmp(a[1], Op2::I(0));
                c
            }
            _ => {
                self.cmp(a[0], b[0]);
                let b = self.op2(b[1]);
                self.a.alu(Alu::Sbc, true, LR, a[1], b);
                c
            }
        }
    }

    /// The condition `cc` of a - b after `LR - a` was compared, b in LR.
    fn turned(&mut self, cc: u8, a: Reg, by: u8) -> Cond {
        match cc >> 1 {
            6 => [Cond::Gt, Cond::Le][usize::from(cc & 1)],
            7 => [Cond::Ge, Cond::Lt][usize::from(cc & 1)],
            _ => {
                // The sign or the overflow of a - b itself.
                self.a.alu(Alu::Rsb, true, LR, LR, Op2::S(a, Shift::Lsl, by));
                borrow(cc)
            }
        }
    }

    /// `compare` with a constant for "at most" and "more": below the next.
    fn compare_most(&mut self, a: [Reg; 2], b: [Val; 2], cc: u8) -> Cond {
        let (Val::I(l), Val::I(h)) = (b[0], b[1]) else {
            self.a.bad = true; // `Pend` has two registers or a constant
            return Cond::Eq;
        };
        let next = (u64::from(h) << 32 | u64::from(l)).wrapping_add(1);
        if next == 0 && cc >> 1 == 3 {
            // At most the greatest: always.
            self.a.cmp(a[0], Op2::R(a[0]));
            return [Cond::Eq, Cond::Ne][usize::from(cc & 1)];
        }
        self.cmp(a[0], Val::I(next as u32));
        let b = self.op2(Val::I((next >> 32) as u32));
        self.a.alu(Alu::Sbc, true, LR, a[1], b);
        [Cond::Lo, Cond::Hs, Cond::Lt, Cond::Ge][usize::from(cc >> 2 & 2 | cc & 1)]
    }

    /// CF to the processor's carry, or its opposite with `borrow`. What
    /// follows must keep the flags. LR is changed, and what `cond` does.
    fn carry(&mut self, borrows: bool) {
        // B: then C is one or the other.
        let c = self.cond(2);
        if (c == Cond::Lo) != borrows {
            self.a.alu(Alu::Sbc, true, LR, LR, Op2::R(LR));
            self.a.cmn(LR, Op2::I(1));
        }
        self.a.keep = true;
    }

    // --- Thunks ----------------------------------------------------------------------

    /// A register's contents are to go, and it is this instruction's.
    fn fix(&mut self, r: Reg) -> Reg {
        self.shelter(1 << r);
        self.drop(r);
        self.touch(r)
    }

    /// The operands of the flags out of these registers.
    fn shelter(&mut self, from: u16) {
        while self.pins & from != 0 {
            let r = (self.pins & from).trailing_zeros() as Reg;
            let taken = self.lock | self.pins | from | LOST;
            let free = |t: &&Reg| taken >> **t & 1 == 0;
            let empty = |t: &&Reg| self.held[usize::from(**t)] == 0 && **t != self.zero;
            let age = |t: &&Reg| self.age[usize::from(**t)];
            let found = POOL.iter().filter(free).find(empty);
            let found = found.or_else(|| POOL.iter().filter(free).min_by_key(age));
            let Some(&to) = found else {
                self.write_flags();
                return;
            };
            self.drop(to);
            self.a.mov(to, r);
            let mut p = self.flags;
            for q in [&mut p.a, &mut p.b, &mut p.r].into_iter().flatten().filter(|q| **q == r) {
                *q = to;
            }
            self.flags = p;
            self.pins = p.pins();
            // What the register has of the guest's moves along.
            let held = core::mem::take(&mut self.held[usize::from(r)]);
            self.held[usize::from(to)] = held;
            for h in (0..32).filter(|h| held >> h & 1 != 0) {
                self.at[h] = to;
            }
            if self.zero == r {
                self.zero = to;
            }
        }
    }

    /// A call that comes back, with halfwords behind it.
    fn call(&mut self, t: Thunk, data: &[u16]) {
        self.shelter(LOST);
        self.go(t);
        if let Some(u) = &mut self.until
            && u.at == self.a.at
        {
            u.found = Some((self.done, self.place, self.flags));
            self.a.bad = true;
        }
        for h in data {
            self.a.half(*h);
        }
        self.lose(LOST);
        self.lock &= !LOST;
    }

    fn go(&mut self, t: Thunk) {
        let at = self.thunks.at[usize::from(t)];
        self.a.bl(self.thunks.from + i32::from(at));
    }

    /// `op` at `d`'s memory operand. `value`: the register's number, for
    /// those that have one in the guest.
    fn access(&mut self, d: &Fields, op: Access, value: usize) {
        let value = value as u16;
        let (base, index) = (d.parts >> 4 & 31, d.parts >> 9 & 31);
        let scale = (d.parts >> 14 & 3) as u16;
        let disp = d.value;
        if base == BASE_RIP && index == INDEX_NONE {
            let data = [value, disp as u16, (disp >> 16) as u16];
            return self.call(access(Form::Const, op), &data);
        }
        if base < 16 {
            let head = value | (base as u16) << 4;
            let by = op.size().min(3);
            let short = disp >> by;
            if index == INDEX_NONE && base == RSP as u32 && (0..4096).contains(&disp) {
                return self.call(access(Form::Stack, op), &[value | (disp as u16) << 4]);
            }
            if index == INDEX_NONE && short << by == disp && i8::try_from(short).is_ok() {
                return self.call(access(Form::Short, op), &[head | (short as u16) << 8]);
            }
            if let Ok(disp) = i16::try_from(disp) {
                let rest =
                    if index == INDEX_NONE { 1 << 14 } else { (index as u16) << 8 | scale << 12 };
                return self.call(access(Form::Long, op), &[head | rest, disp as u16]);
            }
        }
        self.address(d);
        self.call(access(Form::Pair, op), &[value]);
    }

    /// The operand's address to r0 and r1.
    fn address(&mut self, d: &Fields) {
        let keep = self.lock;
        let (lo, hi) = (self.fix(0), self.fix(1));
        let (l, h) = self.ea(d, [lo, hi]);
        self.a.mov(lo, l);
        match h {
            Some(h) => self.a.mov(hi, h),
            None => self.a.imm(hi, 0),
        }
        self.lock = keep | 3;
    }

    /// `d`'s address, not RIP's: in `to`, or where it is already.
    fn ea(&mut self, d: &Fields, to: [Reg; 2]) -> (Reg, Option<Reg>) {
        let (base, index) = (d.parts >> 4 & 31, d.parts >> 9 & 31);
        let scale = (d.parts >> 14 & 3) as u8;
        let disp = d.value;
        let mut at = None;
        if base == BASE_GS {
            self.a.pair(true, to[0], to[1], CPU, offset_of!(Cpu, gs_base) as u32);
            at = Some((to[0], Some(to[1])));
        } else if base < 16 {
            at = Some(self.regs(base as usize));
        }
        if index != INDEX_NONE {
            let i = self.regs(index as usize);
            let l = i.0;
            let shifted =
                |r: Reg| if scale == 0 { Op2::R(r) } else { Op2::S(r, Shift::Lsl, scale) };
            // The index' upper half.
            let mut upper = i.1.map(Op2::R);
            if scale != 0 {
                self.a.shift(Shift::Lsr, false, LR, l, 32 - scale);
                if let Some(h) = i.1 {
                    self.a.alu(Alu::Orr, false, LR, LR, shifted(h));
                }
                upper = Some(Op2::R(LR));
            }
            match at {
                None => {
                    if let Some(Op2::R(r)) = upper {
                        self.a.mov(to[1], r);
                    } else {
                        self.a.imm(to[1], 0);
                    }
                    if scale == 0 {
                        self.a.mov(to[0], l);
                    } else {
                        self.a.shift(Shift::Lsl, false, to[0], l, scale);
                    }
                }
                Some((lo, hi)) => {
                    self.a.alu(Alu::Add, true, to[0], lo, shifted(l));
                    match (hi, upper) {
                        (Some(hi), u) => {
                            self.a.alu(Alu::Adc, false, to[1], hi, u.unwrap_or(Op2::I(0)));
                        }
                        (None, Some(Op2::R(r))) => {
                            self.a.alu(Alu::Adc, false, to[1], r, Op2::I(0));
                        }
                        (None, _) => {
                            self.a.keep = true;
                            self.a.imm(to[1], 0);
                            self.a.keep = false;
                            self.a.alu(Alu::Adc, false, to[1], to[1], Op2::I(0));
                        }
                    }
                }
            }
            at = Some((to[0], Some(to[1])));
        }
        match at {
            None => {
                self.a.imm(to[0], disp as u32);
                self.a.imm(to[1], (disp >> 31) as u32);
                (to[0], Some(to[1]))
            }
            Some(from) if disp == 0 => from,
            Some((lo, hi)) => {
                self.alu(Alu::Add, true, to[0], lo, Val::I(disp as u32));
                let more = Op2::I((disp >> 31) as u32);
                match hi {
                    Some(hi) => self.a.alu(Alu::Adc, false, to[1], hi, more),
                    None => {
                        self.a.keep = true;
                        self.a.imm(to[1], 0);
                        self.a.keep = false;
                        self.a.alu(Alu::Adc, false, to[1], to[1], more);
                    }
                }
                (to[0], Some(to[1]))
            }
        }
    }

    /// A guest register's halves; None: the upper one is 0.
    fn regs(&mut self, g: usize) -> (Reg, Option<Reg>) {
        if self.is_zero(half(g, 1)) {
            return (self.half(half(g, 0)), None);
        }
        let [l, h] = self.both(g);
        (l, Some(h))
    }

    /// Loads 1 << `size` bytes of `d`'s operand, zeros above, to r0 and r1;
    /// `open`: with r2 the way to write them.
    fn load(&mut self, d: &Fields, size: u8, open: bool) -> [Reg; 2] {
        use Access::*;
        let ops = if open { [Open1, Open2, Open4, Open8] } else { [Get1, Get2, Get4, Get8] };
        self.access(d, ops[usize::from(size)], 0);
        self.touch(0);
        if size == 3 {
            self.touch(1);
        }
        if open {
            self.touch(2);
        }
        [0, if size == 3 { 1 } else { NONE }]
    }

    /// Stores back to what `load` opened. LR is changed.
    fn store(&mut self, size: u8, v: [Val; 2]) {
        for (i, v) in v.into_iter().take(if size == 3 { 2 } else { 1 }).enumerate() {
            let r = match v {
                Val::R(r) => r,
                Val::I(i) => {
                    self.a.imm(LR, i);
                    LR
                }
            };
            let what = [Mem::Strb, Mem::Strh, Mem::Str, Mem::Str][usize::from(size)];
            self.a.mem(what, r, 2, i as u32 * 4);
        }
    }

    /// Stores r2 (and r3), which have the value.
    fn put(&mut self, d: &Fields, size: u8) {
        use Access::*;
        self.access(d, [Put1, Put2, Put4, Put8][usize::from(size)], 0);
    }

    /// Two values to r2 and r3.
    fn pair(&mut self, v: [Reg; 2]) {
        let (l, h) = (self.fix(2), self.fix(3));
        self.moves2([l, h], v);
    }

    /// `to` = `from`, whatever the order.
    fn moves2(&mut self, to: [Reg; 2], from: [Reg; 2]) {
        if to[0] == from[1] {
            self.a.mov(LR, from[1]);
            self.a.mov(to[0], from[0]);
            self.a.mov(to[1], LR);
        } else {
            self.a.mov(to[0], from[0]);
            self.a.mov(to[1], from[1]);
        }
    }

    /// r0 (and r1), just loaded, are a guest register's copy.
    fn loaded(&mut self, g: usize, high: bool) {
        self.moved(half(g, 0), Some(0));
        self.moved(half(g, 1), high.then_some(1));
    }

    /// The immediate beside a memory operand.
    fn beside(&mut self, d: &Fields) -> i32 {
        if is_wide(d) { self.wide.next().map_or(0, |v| *v as i32) } else { d.small() }
    }

    // --- Leaving the block --------------------------------------------------------------

    fn step(&mut self, d: &Fields) {
        self.write_flags();
        self.pend(Pend::state(WRITTEN));
        self.go(STEP);
        self.a.half(u16::from(d.len) << 12 | (self.a.at / 2) as u16);
        self.a.half(self.place << 6 | self.done);
        self.lose(u16::MAX);
        self.at = [NONE; 32];
        self.zeros = 0;
    }

    /// To the code at `target` (its upper half is the block's), with
    /// `flags` pending, `done` instructions done. A way back looks at the
    /// count: so no circle goes without.
    fn exit(&mut self, target: u32, done: u16, flags: Pend) {
        self.save(flags);
        let back = target <= (self.rip as u32).wrapping_add(self.place.into());
        if done != 0 {
            self.a.alu(Alu::Sub, true, LEFT, LEFT, Op2::I(done.into()));
        } else if back {
            self.a.cmp(LEFT, Op2::I(0));
        }
        let by = target.wrapping_sub(self.rip as u32) as i32;
        let near = i16::try_from(by).ok().filter(|by| i32::from(*by).abs() <= self.thunks.near);
        match self.exits.get_mut(self.links) {
            Some(e) => *e = self.a.at as u16 | u16::from(near.is_none()),
            None => self.a.bad = true,
        }
        self.links += 1;
        if back {
            for h in NOP {
                self.a.half(h);
            }
        }
        if let Some(by) = near {
            self.go(LINK);
            self.a.half(by as u16);
        } else {
            self.go(FAR);
            self.a.word(target);
        }
    }

    /// To the address in `to`.
    fn jump(&mut self, to: [Reg; 2]) {
        self.save(self.flags);
        self.a.keep = false;
        self.moves2([0, 1], to);
        self.go(JUMP);
        self.a.half(self.done + 1);
    }

    /// The code the sites branch to, and the block's end.
    fn finish(mut self) -> Option<Made> {
        self.a.keep = false;
        for i in 0..self.count {
            let s = *self.sites.get(i)?;
            self.a.land(s.at.into());
            self.place = s.place;
            if s.what & ODD == 0 {
                self.exit(s.value, s.what, s.flags);
                continue;
            }
            self.save(s.flags);
            self.go(STEP);
            self.a.half((self.a.at / 2) as u16);
            self.a.half(s.place << 6 | s.what & 63);
        }
        for i in 0..self.links {
            self.a.half(*self.exits.get(i)?);
        }
        (!self.a.bad).then_some(Made { len: self.a.at, exits: self.links })
    }

    fn site(&mut self, s: Site) {
        match self.sites.get_mut(self.count) {
            Some(to) => *to = s,
            None => self.a.bad = true,
        }
        self.count += 1;
    }

    /// The interpreter's if `c`.
    fn odd_if(&mut self, c: Cond) {
        let at = self.a.b_if(c) as u16;
        let (what, place) = (ODD | self.done, self.place);
        self.site(Site { at, what, place, value: 0, flags: self.flags });
    }

    // --- The stack ------------------------------------------------------------------------

    /// `Cpu` alone has a guest register now.
    fn elsewhere(&mut self, g: usize) {
        for h in 0..2 {
            self.moved(half(g, h), None);
            self.zeros &= !(1 << half(g, h));
        }
    }

    fn moved_rsp(&mut self) {
        self.elsewhere(RSP);
    }

    fn push_next(&mut self, next: u32) {
        self.call(PUSH_NEXT, &[next as u16, (next >> 16) as u16]);
        self.moved_rsp();
    }

    // --- The instructions --------------------------------------------------------------------

    /// One instruction; `need`: somebody may see the flags it leaves.
    /// False: the block ends with it.
    #[allow(clippy::too_many_lines)]
    fn one(&mut self, d: &Fields, need: bool) -> bool {
        use Kind::*;
        let (reg, rm, op) = (d.reg(), d.rm(), d.op());
        let next = (self.rip as u32).wrapping_add(self.place.into()).wrapping_add(d.len.into());
        let sext = |v: i32| [Val::I(v as u32), Val::I((v >> 31) as u32)];
        let n = u8::from(d.wide()); // log2 of an N operand's size
        let mask_n = |v: i32| [Val::I(v as u32 & d.mask_n()), Val::I(0)];
        match d.kind {
            Nop => {}
            AluRR4 | AluRR8 | AluRI4 | AluRI8 | AluRM4 | AluRM8 => {
                let size = if matches!(d.kind, AluRR4 | AluRI4 | AluRM4) { 2 } else { 3 };
                let to = if matches!(d.kind, AluRM4 | AluRM8) { reg } else { rm };
                let same = d.kind == AluRR4 || d.kind == AluRR8;
                if same && reg == rm && matches!(op, 5 | 6) {
                    // Zero, and its flags.
                    self.pend(Pend::state(DEAD));
                    self.set(to, [None; 2]);
                    if need {
                        let z = self.zero();
                        let a = if size == 3 { [z; 2] } else { [z, NONE] };
                        self.pend(Pend { code: lazy::LOGIC, size, a, r: a, ..Pend::state(0) });
                    }
                    self.done += 1;
                    return true;
                }
                if matches!(op, 2 | 3) {
                    return self.with_carry(d, size, to);
                }
                let b = match d.kind {
                    AluRR4 => [self.val(half(reg, 0)), Val::I(0)],
                    AluRR8 => {
                        // `Pend` has registers or a constant.
                        self.vals(reg, need && matches!(op, 0 | 5 | 7))
                    }
                    AluRI4 | AluRI8 => sext(d.value),
                    _ => self.load(d, size, false).map(Val::R),
                };
                let b = if size == 2 { [b[0], Val::I(0)] } else { b };
                let a = if size == 3 { self.both(to) } else { [self.half(half(to, 0)), NONE] };
                if let Some(r) = self.arith(op, size, a, b, need, Some(to)) {
                    self.set(to, r);
                }
            }
            AluMR4 | AluMR8 | AluMI4 | AluMI8 | AluMRN | AluMIN => {
                let size = match d.kind {
                    AluMRN | AluMIN => n,
                    AluMR4 | AluMI4 => 2,
                    _ => 3,
                };
                let cmp = op & 7 == 7;
                let a = self.load(d, size, !cmp);
                let b = match d.kind {
                    AluMR8 => self.vals(reg, true),
                    AluMR4 => [self.val(half(reg, 0)), Val::I(0)],
                    AluMRN => [Val::R(self.get_n(reg, d.wide())), Val::I(0)],
                    AluMIN => mask_n(d.small()),
                    _ => sext(self.beside(d)),
                };
                if let Some(r) = self.arith(op & 7, size, a, b, need, None) {
                    self.store(size, r.map(|r| r.map_or(Val::I(0), Val::R)));
                }
            }
            AluRRN | AluRIN | AluRMN => {
                let to = if d.kind == AluRMN { reg } else { rm };
                let b = match d.kind {
                    AluRRN => [Val::R(self.get_n(reg, d.wide())), Val::I(0)],
                    AluRIN => mask_n(d.value),
                    _ => [Val::R(self.load(d, n, false)[0]), Val::I(0)],
                };
                let a = [self.get_n(to, d.wide()), NONE];
                if let Some([Some(r), _]) = self.arith(op & 7, n, a, b, need, None) {
                    self.set_n(to, r, d.wide());
                }
            }
            MovRR4 => match self.val(half(reg, 0)) {
                Val::R(r) => self.set(rm, [Some(r), None]),
                Val::I(_) => self.set(rm, [None; 2]),
            },
            MovRR8 => {
                let v = self.vals(reg, false).map(|v| match v {
                    Val::R(r) => Some(r),
                    Val::I(_) => None,
                });
                self.set(rm, v);
            }
            MovRI4 | MovRI8 => {
                let high = if d.kind == MovRI8 { (d.value >> 31) as u32 } else { 0 };
                self.set_const(rm, [d.value as u32, high]);
            }
            MovRI64 => {
                let high = self.wide.next().copied().unwrap_or_default();
                self.set_const(rm, [d.value as u32, high]);
            }
            MovRM4 => {
                self.access(d, Access::Load4, reg);
                self.loaded(reg, false);
            }
            MovRM8 => {
                self.access(d, Access::Load8, reg);
                self.loaded(reg, true);
            }
            MovMR4 => self.access(d, Access::Store4, reg),
            MovMR8 => self.access(d, Access::Store8, reg),
            MovMRN => self.access(d, [Access::Store1, Access::Store2][usize::from(n)], reg),
            MovMI4 | MovMI8 | MovMIN => {
                let (size, v) = match d.kind {
                    MovMIN => (n, d.small() as u32 & d.mask_n()),
                    MovMI4 => (2, self.beside(d) as u32),
                    _ => (3, self.beside(d) as u32),
                };
                let l = self.fix(2);
                self.a.imm(l, v);
                if size == 3 {
                    let h = self.fix(3);
                    self.a.imm(h, (v as i32 >> 31) as u32);
                }
                self.put(d, size);
            }
            MovRRN | MovRIN | MovRMN => {
                let v = match d.kind {
                    MovRRN => self.half(half(reg, 0)),
                    MovRIN => {
                        let r = self.alloc();
                        self.a.imm(r, d.value as u32 & d.mask_n());
                        r
                    }
                    _ => self.load(d, n, false)[0],
                };
                self.set_n(if d.kind == MovRMN { reg } else { rm }, v, d.wide());
            }
            ExtendR | ExtendM => {
                let how = op & 7;
                let signed = how >= SX1;
                let v = if d.kind == ExtendR {
                    let s = self.half(half(rm, 0));
                    if how == SX4 {
                        s
                    } else {
                        let r = self.dest(half(reg, 0));
                        self.a.extend(signed, how & 1 != 0, r, s);
                        r
                    }
                } else {
                    let what = match how {
                        ZX1 => Access::Load1,
                        ZX2 => Access::Load2,
                        SX1 => Access::Get1S,
                        SX4 => Access::Get4,
                        _ => Access::Get2S,
                    };
                    self.access(d, what, reg);
                    if !signed {
                        self.loaded(reg, false);
                        self.done += 1;
                        return true;
                    }
                    self.touch(0)
                };
                let mut high = None;
                if op & TO8 != 0 && v != self.zero {
                    let h = self.alloc();
                    self.a.shift(Shift::Asr, false, h, v, 31);
                    high = Some(h);
                }
                self.set(reg, [Some(v), high]);
            }
            Lea4 | Lea8 => self.lea(d),
            PushR => {
                self.call(PUSH + rm as Thunk, &[]);
                self.moved_rsp();
            }
            PushI | PushM => {
                if d.kind == PushI {
                    let (l, h) = (self.fix(2), self.fix(3));
                    self.a.imm(l, d.value as u32);
                    self.a.imm(h, (d.value >> 31) as u32);
                } else {
                    let v = self.load(d, 3, false);
                    self.pair(v);
                }
                self.call(PUSH_PAIR, &[]);
                self.moved_rsp();
            }
            PopR => {
                self.call(POP + rm as Thunk, &[]);
                self.moved_rsp();
                self.loaded(rm, true);
            }
            Leave => {
                // [RBP], as `Form::Short` tells it.
                self.call(access(Form::Short, Access::Get8), &[(RBP as u16) << 4]);
                let v = [self.touch(0), self.touch(1)];
                let r = self.both(RBP);
                let to = [self.alloc(), self.alloc()];
                self.add_const(to, r, 8);
                self.set(RSP, to.map(Some));
                self.set(RBP, v.map(Some));
            }
            Jcc => {
                let c = self.cond(op as u8);
                let at = self.a.b_if(c);
                self.done += 1;
                self.site(Site {
                    at: at as u16,
                    what: self.done,
                    place: self.place,
                    value: d.value as u32,
                    flags: self.flags,
                });
                return true;
            }
            Jmp => {
                self.exit(d.value as u32, self.done + 1, self.flags);
                return false;
            }
            Call => {
                self.push_next(next);
                self.exit(d.value as u32, self.done + 1, self.flags);
                return false;
            }
            JmpR | JmpM | CallR | CallM => {
                let mut to = if matches!(d.kind, JmpR | CallR) {
                    self.both(rm)
                } else {
                    self.load(d, 3, false)
                };
                if matches!(d.kind, CallR | CallM) {
                    // Where the thunk leaves it alone (and CALL RSP goes
                    // where it pointed before).
                    if to.iter().any(|r| LOST >> r & 1 != 0) || rm == RSP {
                        let keep = self.lock;
                        self.lock |= LOST;
                        let kept = [self.alloc(), self.alloc()];
                        self.lock = keep | 1 << kept[0] | 1 << kept[1];
                        self.moves2(kept, to);
                        to = kept;
                    }
                    self.push_next(next);
                }
                self.jump(to);
                return false;
            }
            Ret => {
                self.write_flags();
                self.call(RET, &[self.done + 1]);
                return false;
            }
            UnaryR4 | UnaryR8 => {
                let size = if d.kind == UnaryR4 { 2 } else { 3 };
                let a = if size == 3 { self.both(rm) } else { [self.half(half(rm, 0)), NONE] };
                let r = self.unary(op, size, a, need, Some(rm));
                self.set(rm, r);
            }
            UnaryM4 | UnaryM8 => {
                let size = if d.kind == UnaryM4 { 2 } else { 3 };
                let a = self.load(d, size, true);
                let r = self.unary(op, size, a, need, None);
                self.store(size, r.map(|r| r.map_or(Val::I(0), Val::R)));
            }
            TestRR4 | TestRI4 => {
                let a = [self.half(half(rm, 0)), NONE];
                let same = d.kind == TestRR4 && reg == rm;
                let b =
                    if d.kind == TestRR4 { self.val(half(reg, 0)) } else { Val::I(d.value as u32) };
                self.test(2, a, [b, Val::I(0)], same, need);
            }
            TestRR8 | TestRI8 => {
                let a = self.both(rm);
                let same = d.kind == TestRR8 && reg == rm;
                let b = if d.kind == TestRR8 { self.vals(reg, false) } else { sext(d.value) };
                self.test(3, a, b, same, need);
            }
            TestMI4 => {
                let i = self.beside(d);
                let a = self.load(d, 2, false);
                self.test(2, a, [Val::I(i as u32), Val::I(0)], false, need);
            }
            TestRRN | TestRIN | TestMIN => {
                let a = if d.kind == TestMIN {
                    self.load(d, n, false)[0]
                } else {
                    self.get_n(rm, d.wide())
                };
                let same = d.kind == TestRRN && reg == rm;
                let b = match d.kind {
                    TestRRN => Val::R(self.half(half(reg, 0))),
                    TestRIN => Val::I(d.value as u32 & d.mask_n()),
                    _ => Val::I(d.small() as u32 & d.mask_n()),
                };
                self.test(n, [a, NONE], [b, Val::I(0)], same, need);
            }
            ShiftRI4 | ShiftRC4 => self.shift4(d, need),
            ShiftRI8 => self.shift8(op, (d.value & 63) as u8, rm, need),
            ShiftRC8 => self.shift8_by(op, rm, need),
            ImulRR4 | ImulRM4 | ImulRI4 | ImulRR8 | ImulRM8 | ImulRI8 => {
                let size = if matches!(d.kind, ImulRR4 | ImulRM4 | ImulRI4) { 2 } else { 3 };
                let b = match d.kind {
                    ImulRM4 | ImulRM8 => self.load(d, size, false),
                    ImulRI4 | ImulRI8 => {
                        let r = [self.alloc(), if size == 3 { self.alloc() } else { NONE }];
                        self.a.imm(r[0], d.value as u32);
                        if size == 3 {
                            self.a.imm(r[1], (d.value >> 31) as u32);
                        }
                        r
                    }
                    _ if size == 3 => self.both(rm),
                    _ => [self.half(half(rm, 0)), NONE],
                };
                let from = if matches!(d.kind, ImulRI4 | ImulRI8) { rm } else { reg };
                let a = if size == 3 { self.both(from) } else { [self.half(half(from, 0)), NONE] };
                self.pend(Pend::state(DEAD));
                if need {
                    let code = lazy::IMUL;
                    self.pend(Pend { code, size, a, b, ..Pend::state(code) });
                }
                let l = self.alloc();
                if size == 2 {
                    self.a.mul(l, a[0], b[0]);
                    self.set(reg, [Some(l), None]);
                } else {
                    let h = self.alloc();
                    self.a.mull(false, l, h, a[0], b[0]);
                    self.a.mla(h, a[0], b[1], h);
                    self.a.mla(h, a[1], b[0], h);
                    self.set(reg, [Some(l), Some(h)]);
                }
            }
            MulDivR4 if op == 6 => {
                // Of what has no upper half, as nearly all are.
                if !self.is_zero(half(RDX, 0)) {
                    return self.odd(d);
                }
                let by = self.half(half(rm, 0));
                let a = self.half(half(RAX, 0));
                let (q, r) = (self.alloc(), self.alloc());
                self.a.cmp(by, Op2::I(0));
                self.odd_if(Cond::Eq);
                self.a.udiv(q, a, by);
                self.a.mls(r, q, by, a);
                self.set(RAX, [Some(q), None]);
                self.set(RDX, [Some(r), None]);
            }
            MulDivR4 if op == 7 => {
                // Of what fits in 32 bits (CDQ comes before nearly all),
                // but not by -1, which may not fit then.
                let by = self.half(half(rm, 0));
                let a = self.half(half(RAX, 0));
                let h = self.half(half(RDX, 0));
                let (q, r) = (self.alloc(), self.alloc());
                self.a.cmp(h, Op2::S(a, Shift::Asr, 31));
                self.odd_if(Cond::Ne);
                self.a.alu(Alu::Add, false, LR, by, Op2::I(1));
                self.a.cmp(LR, Op2::I(1));
                self.odd_if(Cond::Ls);
                self.a.sdiv(q, a, by);
                self.a.mls(r, q, by, a);
                self.set(RAX, [Some(q), None]);
                self.set(RDX, [Some(r), None]);
            }
            MulDivR4 => {
                let b = self.half(half(rm, 0));
                let a = self.half(half(RAX, 0));
                self.pend(Pend::state(DEAD));
                let (l, h) = (self.alloc(), self.alloc());
                self.a.mull(op == 5, l, h, a, b);
                let mut over = h;
                if need && op == 5 {
                    over = self.alloc();
                    self.a.alu(Alu::Eor, false, over, h, Op2::S(l, Shift::Asr, 31));
                }
                self.set(RAX, [Some(l), None]);
                self.set(RDX, [Some(h), None]);
                if need {
                    self.over(2, [l, NONE], over);
                }
            }
            MulDivR8 => {
                let b = self.both(rm);
                let a = self.both(RAX);
                self.pend(Pend::state(DEAD));
                let r = [self.alloc(), self.alloc(), self.alloc(), self.alloc()];
                self.a.mull(false, r[0], r[1], a[0], b[0]);
                self.a.imm(r[2], 0);
                self.a.umaal(r[1], r[2], a[0], b[1]);
                self.a.imm(r[3], 0);
                self.a.umaal(r[1], r[3], a[1], b[0]);
                self.a.umaal(r[2], r[3], a[1], b[1]);
                self.set(RAX, [Some(r[0]), Some(r[1])]);
                self.set(RDX, [Some(r[2]), Some(r[3])]);
                if need {
                    // The factors are done with.
                    self.lock = r.iter().fold(0, |l, r| l | 1 << r);
                    let over = self.alloc();
                    self.a.alu(Alu::Orr, false, over, r[2], Op2::R(r[3]));
                    self.over(3, [r[0], r[1]], over);
                }
            }
            Cdq | Cqo => {
                let s = self.half(half(RAX, usize::from(d.kind == Cqo)));
                let r = self.dest(half(RDX, 0));
                self.a.shift(Shift::Asr, false, r, s, 31);
                self.set(RDX, [Some(r), (d.kind == Cqo).then_some(r)]);
            }
            Cwde => {
                let s = self.half(half(RAX, 0));
                let r = self.dest(half(RAX, 0));
                self.a.extend(true, true, r, s);
                self.set(RAX, [Some(r), None]);
            }
            Cdqe => {
                let s = self.half(half(RAX, 0));
                let r = self.alloc();
                self.a.shift(Shift::Asr, false, r, s, 31);
                self.set(RAX, [Some(s), Some(r)]);
            }
            SetR | SetM => {
                let c = self.cond(op as u8);
                self.a.keep = true;
                let r = self.alloc();
                self.a.it(c, &[false]);
                self.a.imm(r, 1);
                self.a.imm(r, 0);
                self.a.keep = false;
                if d.kind == SetR {
                    self.set_n(rm, r, false);
                } else {
                    let to = self.fix(2);
                    self.a.mov(to, r);
                    self.put(d, 0);
                }
            }
            CmovR4 | CmovR8 | CmovM4 | CmovM8 => return self.cmov(d),
            Bswap4 | Bswap8 => {
                let long = d.kind == Bswap8;
                let s = if long { self.both(rm) } else { [self.half(half(rm, 0)), NONE] };
                let l = self.alloc();
                if long {
                    let h = self.alloc();
                    self.a.rev(l, s[1]);
                    self.a.rev(h, s[0]);
                    self.set(rm, [Some(l), Some(h)]);
                } else {
                    self.a.rev(l, s[0]);
                    self.set(rm, [Some(l), None]);
                }
            }
            XchgRR4 => {
                let (a, b) = (self.half(half(rm, 0)), self.half(half(reg, 0)));
                self.set(rm, [Some(b), None]);
                self.set(reg, [Some(a), None]);
            }
            XchgRR8 => {
                let (a, b) = (self.both(rm), self.both(reg));
                self.set(rm, b.map(Some));
                self.set(reg, a.map(Some));
            }
            XchgMR4 | XchgMR8 | XaddMR4 | XaddMR8 | CmpxchgMR4 | CmpxchgMR8 => {
                self.exchange(d, need);
            }
            MovXX => {
                let (l, h) = (self.alloc(), self.alloc());
                for at in [0, 8] {
                    self.a.pair(true, l, h, CPU, xmm(rm) + at);
                    self.a.pair(false, l, h, CPU, xmm(reg) + at);
                }
            }
            MovXM => self.access(d, Access::LoadX, reg),
            MovXMA => self.access(d, Access::LoadXA, reg),
            MovMX => self.access(d, Access::StoreX, reg),
            MovMXA => self.access(d, Access::StoreXA, reg),
            LogicXX => {
                if op == 3 && reg == rm {
                    let z = self.zero();
                    self.a.pair(false, z, z, CPU, xmm(reg));
                    self.a.pair(false, z, z, CPU, xmm(reg) + 8);
                } else {
                    let a = [self.alloc(), self.alloc()];
                    let b = [self.alloc(), self.alloc()];
                    for at in [0, 8] {
                        self.a.pair(true, a[0], a[1], CPU, xmm(reg) + at);
                        self.a.pair(true, b[0], b[1], CPU, xmm(rm) + at);
                        self.logic(op, a, b);
                        self.a.pair(false, a[0], a[1], CPU, xmm(reg) + at);
                    }
                }
            }
            MovXM4 | MovXM8 | MovXR4 | MovXR8 => {
                let long = matches!(d.kind, MovXM8 | MovXR8);
                let size = if long { 3 } else { 2 };
                let v = match d.kind {
                    MovXM4 | MovXM8 => self.load(d, size, false),
                    MovXR8 => self.both(rm),
                    _ => [self.half(half(rm, 0)), NONE],
                };
                let z = self.zero();
                self.a.pair(false, v[0], if long { v[1] } else { z }, CPU, xmm(reg));
                self.a.pair(false, z, z, CPU, xmm(reg) + 8);
            }
            MovMX4 | MovMX8 | MovRX4 | MovRX8 => {
                let long = matches!(d.kind, MovMX8 | MovRX8);
                let l = self.fix(2);
                let h = if long { self.fix(3) } else { NONE };
                if long {
                    self.a.pair(true, l, h, CPU, xmm(reg));
                } else {
                    self.a.mem(Mem::Ldr, l, CPU, xmm(reg));
                }
                if matches!(d.kind, MovRX4 | MovRX8) {
                    self.set(rm, [Some(l), long.then_some(h)]);
                } else {
                    self.put(d, if long { 3 } else { 2 });
                }
            }
            SingleXX | SingleXM => {
                let thunk = if d.kind == SingleXM {
                    self.load(d, 2, false);
                    SINGLE_M
                } else {
                    SINGLE
                };
                self.call(thunk + op as Thunk, &[(reg | rm << 4) as u16]);
                if op == single::COMPARE {
                    self.pend(Pend::state(WRITTEN));
                }
            }
            SingleXR => self.call(FROM_INT + op as Thunk, &[(reg | rm << 4) as u16]),
            SingleRX => {
                self.call(TO_INT + op as Thunk, &[(reg | rm << 4) as u16]);
                self.elsewhere(reg);
            }
            #[cfg(feature = "doubles")]
            DoubleXX | DoubleXM => {
                let compare = op == double::COMPARE;
                let mut thunk = if compare { COMPARE_D } else { DOUBLE };
                if d.kind == DoubleXM {
                    self.load(d, 3, false);
                    thunk += 1;
                }
                self.call(thunk, &[(reg | rm << 4) as u16 | (op as u16) << 8]);
                if compare {
                    self.pend(Pend::state(WRITTEN));
                }
            }
            #[cfg(feature = "doubles")]
            DoubleXR => self.call(FROM_INT_D + op as Thunk, &[(reg | rm << 4) as u16]),
            #[cfg(feature = "doubles")]
            DoubleXI => {
                self.load(d, 2 + op as u8, false);
                self.call(FROM_INT_DM + op as Thunk, &[reg as u16]);
            }
            #[cfg(feature = "doubles")]
            DoubleRX => {
                self.call(TO_INT_D + op as Thunk, &[(reg | rm << 4) as u16]);
                self.elsewhere(reg);
            }
            #[cfg(feature = "doubles")]
            Vector => self.call(VECTOR, &[(reg | rm << 4) as u16, d.value as u16]),
            #[cfg(feature = "doubles")]
            LogicXM => {
                let b = self.load16(d);
                let a = [self.alloc(), self.alloc()];
                for at in [0, 8] {
                    if at != 0 {
                        self.a.pair(true, b[0], b[1], 2, at);
                    }
                    self.a.pair(true, a[0], a[1], CPU, xmm(reg) + at);
                    self.logic(op, a, b);
                    self.a.pair(false, a[0], a[1], CPU, xmm(reg) + at);
                }
            }
            #[cfg(feature = "doubles")]
            ShuffleM => {
                self.load16(d);
                self.lock &= !3;
                self.shuffle(d.code(), reg, (2, 0));
            }
            #[cfg(feature = "doubles")]
            VectorM => {
                self.load16(d);
                self.call(VECTOR_M, &[reg as u16, d.code() as u16]);
            }
            #[cfg(feature = "doubles")]
            SingleXI => {
                self.load(d, 2 + op as u8, false);
                self.call(FROM_INT_M + op as Thunk, &[reg as u16]);
            }
            #[cfg(feature = "doubles")]
            MovXX8 => {
                let (l, h, z) = (self.alloc(), self.alloc(), self.zero());
                self.a.pair(true, l, h, CPU, xmm(rm));
                self.a.pair(false, l, h, CPU, xmm(reg));
                self.a.pair(false, z, z, CPU, xmm(reg) + 8);
            }
            #[cfg(feature = "doubles")]
            MovLM | MovHM => {
                let v = self.load(d, 3, false);
                self.a.pair(false, v[0], v[1], CPU, xmm(reg) + if d.kind == MovHM { 8 } else { 0 });
            }
            #[cfg(feature = "doubles")]
            MovMH => {
                let (l, h) = (self.fix(2), self.fix(3));
                self.a.pair(true, l, h, CPU, xmm(reg) + 8);
                self.put(d, 3);
            }
            #[cfg(feature = "doubles")]
            NotR1 => {
                let (l, h) = (self.half(half(rm, 0)), self.half(half(rm, 1)));
                let r = self.alloc();
                self.a.alu(Alu::Eor, false, r, l, Op2::I(0xff));
                self.set(rm, [Some(r), Some(h)]);
            }
            #[cfg(feature = "doubles")]
            Shuffle => self.shuffle(d.value as u32, reg, (CPU, xmm(rm))),
            // `native` says no.
            Slow | Movs | Stos | Cmpxchg16 | BtRR4 | BtRR8 | BtRI4 | BtRI8 => return self.odd(d),
        }
        self.done += 1;
        true
    }

    /// `LogicXX` of 8 bytes, to `a`.
    fn logic(&mut self, op: u32, a: [Reg; 2], b: [Reg; 2]) {
        for i in 0..2 {
            // ANDN: not the destination, and the source.
            let (op, x, y) = match op {
                0 => (Alu::And, a[i], b[i]),
                1 => (Alu::Bic, b[i], a[i]),
                2 => (Alu::Orr, a[i], b[i]),
                _ => (Alu::Eor, a[i], b[i]),
            };
            self.a.alu(op, false, a[i], x, Op2::R(y));
        }
    }

    /// `x64emu`'s `Shuffle` with its second operand at a register's place
    /// and more.
    #[cfg(feature = "doubles")]
    fn shuffle(&mut self, code: u32, reg: usize, second: (Reg, u32)) {
        // The words that change, all read before one is written.
        let from = |n: usize| (code >> (3 * n)) as usize & 7;
        let mut held = [NONE; 4];
        for n in 0..4 {
            if from(n) != n {
                held[n] = self.alloc();
                let (base, at) = [(CPU, xmm(reg)), second][from(n) >> 2];
                self.a.mem(Mem::Ldr, held[n], base, at + from(n) as u32 % 4 * 4);
            }
        }
        for (n, r) in held.into_iter().enumerate().filter(|h| h.1 != NONE) {
            self.a.mem(Mem::Str, r, CPU, xmm(reg) + n as u32 * 4);
        }
    }

    /// The first half of 16 aligned bytes to r0 and r1; r2 leads to them.
    #[cfg(feature = "doubles")]
    fn load16(&mut self, d: &Fields) -> [Reg; 2] {
        let v = self.load(d, 3, false);
        self.touch(2);
        self.a.tst(2, Op2::I(15));
        self.odd_if(Cond::Ne);
        v
    }

    /// The interpreter's after all. (Only for what `needs` takes for a way
    /// out: the flags are there.)
    fn odd(&mut self, d: &Fields) -> bool {
        self.step(d);
        true
    }

    fn set_const(&mut self, g: usize, v: [u32; 2]) {
        let l = (v[0] != 0).then(|| {
            let r = self.alloc();
            self.a.imm(r, v[0]);
            r
        });
        let h = match v[1] {
            0 => None,
            h if h == v[0] => l,
            h => {
                let r = self.alloc();
                self.a.imm(r, h);
                Some(r)
            }
        };
        self.set(g, [l, h]);
    }

    fn over(&mut self, size: u8, r: [Reg; 2], over: Reg) {
        let code = lazy::OVER;
        self.pend(Pend { code, size, a: r, r, b: [over, NONE], ..Pend::state(code) });
    }

    fn lea(&mut self, d: &Fields) {
        let to = d.reg();
        if d.kind == Kind::Lea4 && d.parts >> 4 & 31 < 16 {
            // The lower halves do.
            let index = (d.parts >> 9 & 31) as usize;
            let b = self.half(half(d.rm(), 0));
            let mut v = b;
            if index < 16 {
                let i = self.half(half(index, 0));
                let scale = (d.parts >> 14 & 3) as u8;
                let i = if scale == 0 { Op2::R(i) } else { Op2::S(i, Shift::Lsl, scale) };
                v = self.alloc();
                self.a.alu(Alu::Add, false, v, b, i);
            }
            if d.value != 0 {
                let r = if v == b { self.dest(half(to, 0)) } else { v };
                self.alu(Alu::Add, false, r, v, Val::I(d.value as u32));
                v = r;
            }
            return self.set(to, [Some(v), None]);
        }
        if d.parts >> 4 & 31 == BASE_RIP {
            let high = if d.kind == Kind::Lea4 { 0 } else { (self.rip >> 32) as u32 };
            return self.set_const(to, [d.value as u32, high]);
        }
        let r = [self.dest(half(to, 0)), self.dest(half(to, 1))];
        let (l, h) = self.ea(d, r);
        let mut v = [Some(l), h];
        if d.kind == Kind::Lea4 {
            v[1] = None;
        }
        self.set(to, v);
    }

    /// ADC and SBB whose flags nobody sees.
    fn with_carry(&mut self, d: &Fields, size: u8, to: usize) -> bool {
        use Kind::*;
        if matches!(d.kind, AluRM4 | AluRM8) {
            return self.odd(d);
        }
        let sub = d.op() == 3;
        self.carry(sub);
        // The flags stay from here on.
        let b = match d.kind {
            AluRI4 | AluRI8 => [Val::I(d.value as u32), Val::I((d.value >> 31) as u32)],
            _ if size == 3 => self.vals(d.reg(), false),
            _ => [self.val(half(d.reg(), 0)), Val::I(0)],
        };
        let a = if size == 3 { self.both(to) } else { [self.half(half(to, 0)), NONE] };
        let op = if sub { Alu::Sbc } else { Alu::Adc };
        let d0 = self.dest(half(to, 0));
        let d1 = if size == 3 { Some(self.dest(half(to, 1))) } else { None };
        let b0 = self.op2(b[0]);
        self.a.alu(op, true, d0, a[0], b0);
        if let Some(d1) = d1 {
            let b1 = self.op2(b[1]);
            self.a.alu(op, false, d1, a[1], b1);
        }
        self.a.keep = false;
        self.pend(Pend::state(DEAD));
        self.set(to, [Some(d0), d1]);
        self.done += 1;
        true
    }

    /// INC, DEC, NOT, NEG.
    fn unary(
        &mut self,
        op: u32,
        size: u8,
        a: [Reg; 2],
        need: bool,
        to: Option<usize>,
    ) -> [Option<Reg>; 2] {
        if op < 2 {
            if need {
                // CF is whoever's it was before.
                if self.flags.code & SINCE == 0 || self.flags.code >= WRITTEN {
                    self.write_flags();
                }
                let code = SINCE | if op == 0 { lazy::INC } else { lazy::DEC };
                let a = if size == 3 { a } else { [a[0], NONE] };
                self.pend(Pend { code, size, a, ..Pend::state(code) });
            } else {
                self.pend(Pend::state(DEAD));
            }
        } else if op == 3 {
            self.pend(Pend::state(DEAD));
            let z = if need { Some(self.zero()) } else { None };
            if let Some(z) = z {
                let (code, zero) = (lazy::SUB, if size == 3 { [z; 2] } else { [z, NONE] });
                let b = if size == 3 { a } else { [a[0], NONE] };
                self.pend(Pend { code, size, a: zero, b, ..Pend::state(code) });
            }
        }
        let dest = |t: &mut Self, h: usize| match to {
            Some(g) => t.dest(half(g, h)),
            None => t.alloc(),
        };
        let long = size == 3;
        let l = dest(self, 0);
        let h = long.then(|| dest(self, 1));
        match op {
            0 | 1 => {
                let by = if op == 0 { Alu::Add } else { Alu::Sub };
                self.a.alu(by, long, l, a[0], Op2::I(1));
                if let Some(h) = h {
                    let by = if op == 0 { Alu::Adc } else { Alu::Sbc };
                    self.a.alu(by, false, h, a[1], Op2::I(0));
                }
            }
            2 => {
                self.a.mvn(l, a[0]);
                if let Some(h) = h {
                    self.a.mvn(h, a[1]);
                }
            }
            _ => {
                self.a.alu(Alu::Rsb, long, l, a[0], Op2::I(0));
                if let Some(h) = h {
                    // 0 - upper half - borrow: its complement and carry.
                    self.a.keep = true;
                    self.a.mvn(LR, a[1]);
                    self.a.keep = false;
                    self.a.alu(Alu::Adc, false, h, LR, Op2::I(0));
                }
            }
        }
        if need && op != 2 && self.flags.code < WRITTEN {
            self.flags.r = [l, h.unwrap_or(NONE)];
        }
        [Some(l), h]
    }

    fn shift4(&mut self, d: &Fields, need: bool) {
        let (op, rm) = (d.op(), d.rm());
        let by_cl = d.kind == Kind::ShiftRC4;
        let n = (d.value & 31) as u8;
        let how = match op {
            0 | 1 => Shift::Ror,
            5 => Shift::Lsr,
            7 => Shift::Asr,
            _ => Shift::Lsl,
        };
        let code = match op {
            5 => lazy::SHR,
            7 => lazy::SAR,
            _ => lazy::SHL,
        };
        let a = self.half(half(rm, 0));
        if !by_cl {
            if n == 0 {
                return self.set(rm, [Some(a), None]);
            }
            if op >= 4 {
                self.pend(Pend::state(DEAD));
                if need {
                    self.pend(Pend { code, size: 2, a: [a, NONE], n, ..Pend::state(code) });
                }
            }
            let r = self.dest(half(rm, 0));
            self.a.shift(how, false, r, a, if op == 0 { 32 - n } else { n });
            if need && op >= 4 {
                self.flags.r = [r, NONE];
            }
            return self.set(rm, [Some(r), None]);
        }
        let c = self.half(half(RCX, 0));
        if need {
            self.write_flags();
        } else {
            self.pend(Pend::state(DEAD));
        }
        let r = self.alloc();
        if op == 0 {
            self.a.alu(Alu::Rsb, false, LR, c, Op2::I(32));
            self.a.shift_by(how, r, a, LR);
        } else {
            self.a.alu(Alu::And, need, LR, c, Op2::I(31));
            let none = need.then(|| self.a.b_if_short(Cond::Eq));
            self.a.keep = true;
            self.a.shift_by(how, r, a, LR);
            self.a.keep = false;
            if let Some(none) = none {
                self.a.mem(Mem::Str, a, CTX, AT_A);
                self.a.shift(Shift::Lsl, false, LR, LR, 8);
                self.a.alu(Alu::Orr, false, LR, LR, Op2::I(u32::from(code) | 2 << 4));
                self.a.mem(Mem::Str, LR, CTX, AT_OP);
                let over = self.a.at;
                self.a.half(0);
                self.a.land_short(none);
                self.a.mov(r, a);
                // Past the copy.
                let end = self.a.at;
                self.a.at = over;
                self.a.b(end as i32);
                self.a.at = end;
            }
        }
        self.set(rm, [Some(r), None]);
    }

    fn shift8(&mut self, op: u32, n: u8, g: usize, need: bool) {
        if n == 0 {
            return;
        }
        let s = self.both(g);
        let high_zero = self.is_zero(half(g, 1));
        if op >= 4 {
            self.pend(Pend::state(DEAD));
            if need {
                let code = match op {
                    5 => lazy::SHR,
                    7 => lazy::SAR,
                    _ => lazy::SHL,
                };
                self.pend(Pend { code, size: 3, a: s, n, ..Pend::state(code) });
            }
        }
        let r = match op {
            0 | 1 => {
                // To the left by n, or from the right.
                let n = if op == 0 { n } else { 64 - n };
                let (s, n) = if n >= 32 { ([s[1], s[0]], n - 32) } else { (s, n) };
                if n == 0 {
                    s.map(Some)
                } else {
                    let (l, h) = (self.alloc(), self.alloc());
                    self.a.shift(Shift::Lsl, false, l, s[0], n);
                    self.a.alu(Alu::Orr, false, l, l, Op2::S(s[1], Shift::Lsr, 32 - n));
                    self.a.shift(Shift::Lsl, false, h, s[1], n);
                    self.a.alu(Alu::Orr, false, h, h, Op2::S(s[0], Shift::Lsr, 32 - n));
                    [Some(l), Some(h)]
                }
            }
            5 | 7 => {
                let how = if op == 5 { Shift::Lsr } else { Shift::Asr };
                if op == 5 && high_zero {
                    if n < 32 {
                        let l = self.dest(half(g, 0));
                        self.a.shift(Shift::Lsr, false, l, s[0], n);
                        [Some(l), None]
                    } else {
                        [None; 2]
                    }
                } else if n >= 32 {
                    let mut l = s[1];
                    if n > 32 {
                        l = self.alloc();
                        self.a.shift(how, false, l, s[1], n - 32);
                    }
                    let h = (op == 7).then(|| {
                        let h = self.alloc();
                        self.a.shift(Shift::Asr, false, h, s[1], 31);
                        h
                    });
                    [Some(l), h]
                } else {
                    let (l, h) = (self.dest(half(g, 0)), self.dest(half(g, 1)));
                    self.a.shift(Shift::Lsr, false, l, s[0], n);
                    self.a.alu(Alu::Orr, false, l, l, Op2::S(s[1], Shift::Lsl, 32 - n));
                    self.a.shift(how, false, h, s[1], n);
                    [Some(l), Some(h)]
                }
            }
            _ if n >= 32 => {
                let mut h = s[0];
                if n > 32 {
                    h = self.alloc();
                    self.a.shift(Shift::Lsl, false, h, s[0], n - 32);
                }
                [None, Some(h)]
            }
            _ => {
                let (l, h) = (self.dest(half(g, 0)), self.dest(half(g, 1)));
                if n == 1 {
                    self.a.alu(Alu::Add, true, l, s[0], Op2::R(s[0]));
                    self.a.alu(Alu::Adc, false, h, s[1], Op2::R(s[1]));
                } else {
                    self.a.shift(Shift::Lsl, false, h, s[1], n);
                    self.a.alu(Alu::Orr, false, h, h, Op2::S(s[0], Shift::Lsr, 32 - n));
                    self.a.shift(Shift::Lsl, false, l, s[0], n);
                }
                [Some(l), Some(h)]
            }
        };
        self.set(g, r);
        if need && op >= 4 && self.flags.code < WRITTEN {
            let r = r.map(|r| r.unwrap_or_else(|| self.zero()));
            self.flags.r = r;
        }
    }

    /// SHL, SHR, SAR of 8 bytes by CL. A register's shift by 32 to 255
    /// leaves nothing (or the sign).
    fn shift8_by(&mut self, op: u32, g: usize, need: bool) {
        let s = self.both(g);
        let c = self.half(half(RCX, 0));
        if need {
            self.write_flags();
        } else {
            self.pend(Pend::state(DEAD));
        }
        let (l, h, n) = (self.alloc(), self.alloc(), self.alloc());
        self.a.alu(Alu::And, need, n, c, Op2::I(63));
        let none = need.then(|| self.a.b_if_short(Cond::Eq));
        let code = match op {
            5 => lazy::SHR,
            7 => lazy::SAR,
            _ => lazy::SHL,
        };
        if let Some(none) = none {
            self.a.pair(false, s[0], s[1], CTX, AT_A);
            self.a.shift(Shift::Lsl, false, LR, n, 8);
            self.a.alu(Alu::Orr, false, LR, LR, Op2::I(u32::from(code) | 3 << 4));
            self.a.mem(Mem::Str, LR, CTX, AT_OP);
            self.a.land_short(none);
        }
        // `x`: the half the bits leave, `y` the one they come into.
        let left = !matches!(op, 5 | 7);
        let (this, back) = if left { (Shift::Lsl, Shift::Lsr) } else { (Shift::Lsr, Shift::Lsl) };
        let (x, y, dx, dy) = if left { (s[0], s[1], l, h) } else { (s[1], s[0], h, l) };
        self.a.shift_by(this, dy, y, n);
        self.a.alu(Alu::Rsb, false, LR, n, Op2::I(32));
        self.a.shift_by(back, LR, x, LR);
        self.a.alu(Alu::Orr, false, dy, dy, Op2::R(LR));
        self.a.alu(Alu::Sub, true, LR, n, Op2::I(32));
        if op == 7 {
            self.a.it(Cond::Pl, &[]);
            self.a.shift_by(Shift::Asr, dy, x, LR);
            self.a.shift_by(Shift::Asr, dx, x, n);
        } else {
            self.a.shift_by(this, LR, x, LR);
            self.a.alu(Alu::Orr, false, dy, dy, Op2::R(LR));
            self.a.shift_by(this, dx, x, n);
        }
        self.set(g, [Some(l), Some(h)]);
    }

    fn cmov(&mut self, d: &Fields) -> bool {
        use Kind::*;
        let (reg, cc) = (d.reg(), d.op() as u8);
        let long = matches!(d.kind, CmovR8 | CmovM8);
        let size = if long { 3 } else { 2 };
        let mut v = [NONE; 2];
        let memory = matches!(d.kind, CmovM4 | CmovM8);
        if memory {
            // (The load may take the registers with the flags' result, and
            // FLAGS would take those with what was loaded.)
            if self.far(cc, false) {
                return self.odd(d);
            }
            v = self.load(d, size, false);
        }
        let c = self.cond(cc);
        self.a.keep = true;
        if !memory {
            v = if long { self.both(d.rm()) } else { [self.half(half(d.rm(), 0)), NONE] };
        }
        if long {
            let old = self.both(reg);
            let (l, h) = (self.alloc(), self.alloc());
            self.a.it(c, &[true, false, false]);
            self.moves(&[(l, v[0]), (h, v[1]), (l, old[0]), (h, old[1])]);
            self.set(reg, [Some(l), Some(h)]);
        } else {
            let old = self.half(half(reg, 0));
            let l = self.alloc();
            self.a.it(c, &[false]);
            self.moves(&[(l, v[0]), (l, old)]);
            self.set(reg, [Some(l), None]);
        }
        self.a.keep = false;
        self.done += 1;
        true
    }

    fn moves(&mut self, list: &[(Reg, Reg)]) {
        for (d, s) in list {
            self.a.mov(*d, *s);
        }
    }

    /// XCHG, XADD and CMPXCHG with memory.
    fn exchange(&mut self, d: &Fields, need: bool) {
        use Kind::*;
        let size = if matches!(d.kind, XchgMR4 | XaddMR4 | CmpxchgMR4) { 2 } else { 3 };
        let reg = d.reg();
        let a = self.load(d, size, true);
        let v = if size == 3 { self.both(reg) } else { [self.half(half(reg, 0)), NONE] };
        let long = size == 3;
        let vals = |r: [Reg; 2]| [Val::R(r[0]), if long { Val::R(r[1]) } else { Val::I(0) }];
        let opt = |r: [Reg; 2]| [Some(r[0]), long.then_some(r[1])];
        match d.kind {
            XchgMR4 | XchgMR8 => {
                self.store(size, vals(v));
                self.set(reg, opt(a));
            }
            XaddMR4 | XaddMR8 => {
                if let Some(r) = self.arith(0, size, a, vals(v), need, None) {
                    self.store(size, r.map(|r| r.map_or(Val::I(0), Val::R)));
                }
                self.set(reg, opt(a));
            }
            _ => {
                let old = if long { self.both(RAX) } else { [self.half(half(RAX, 0)), NONE] };
                self.pend(Pend::state(DEAD));
                if need {
                    let (code, a, b) = (lazy::SUB, old, a);
                    self.pend(Pend { code, size, a, b, ..Pend::state(code) });
                }
                self.a.cmp(old[0], Op2::R(a[0]));
                if long {
                    self.a.it(Cond::Eq, &[]);
                    self.a.cmp(old[1], Op2::R(a[1]));
                }
                let other = self.a.b_if_short(Cond::Ne);
                self.store(size, vals(v));
                let end = self.a.at;
                self.a.half(0);
                self.a.land_short(other);
                if long {
                    self.a.pair(false, a[0], a[1], CPU, RAX as u32 * 8);
                } else {
                    self.a.imm(LR, 0);
                    self.a.pair(false, a[0], LR, CPU, RAX as u32 * 8);
                }
                let here = self.a.at;
                self.a.at = end;
                self.a.b(here as i32);
                self.a.at = here;
                self.elsewhere(RAX);
            }
        }
    }
}

fn xmm(i: usize) -> u32 {
    (offset_of!(Cpu, xmm) + 16 * i) as u32
}
