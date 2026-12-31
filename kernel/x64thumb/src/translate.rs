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
//! A memory access compares the address with a page at hand (`Near`).
//! Whatever is not plainly right (another page, the last 15 bytes of one,
//! a page without the right) leaves the block with the guest's state as it
//! was before the instruction, and Rust decides.
//!
//! **A block in memory** (`Header`): 16 bytes, the code, then where each
//! LINK is (`exits`), 2 bytes each from the block's start. Behind a BL to
//! a thunk that leaves (`Thunk`) are halfwords for Rust, the first always
//! how far the block's start is behind them, in halfwords:
//!
//! - LINK, STOP: bits 0-31 of the target.
//! - STEP: the point (bits 0-5 the instructions done since the count was
//!   last taken off r9, bits 6-15 the instruction's place from the
//!   block's first), and the instruction's length.
//! - MISS: the point; `MISS_*` bits with the address' registers (bits 0-3
//!   and 4-7; upper half 15: zero); where to try again, in halfwords from
//!   the block's start; the displacement, or with `MISS_CONST` bits 0-31
//!   of the address, whose upper half is the block's.

use crate::context::{
    AT_A, AT_B, AT_M, AT_OP, AT_READS, AT_STACK, AT_WRITES, COUNT, CPU, CTX, LEFT, LIMIT, REACH,
    Thunk, lazy,
};
use crate::t32::{Alu, Asm, Cond, LR, Mem, Op2, Reg, Shift, modified};
use core::mem::offset_of;
use x64emu::Cpu;
use x64emu::cpu::{RAX, RBP, RCX, RDX, RSP};
use x64emu::fast::{
    BASE_GS, BASE_NONE, BASE_RIP, Decoded, Fields, INDEX_NONE, Kind, SX1, SX4, TO8, WIDE, ZX1, ZX2,
};

pub const HEADER: usize = 16;
/// Instructions in a block at most (a point has 6 bits for them).
pub const LONGEST: usize = 48;
/// Branches out of a block's path at most.
pub const SITES: usize = 72;

pub const MISS_WRITE: u16 = 1 << 8;
pub const MISS_STACK: u16 = 1 << 9;
pub const MISS_CONST: u16 = 1 << 10;
/// The instruction is the interpreter's this time.
pub const MISS_ODD: u16 = 1 << 11;

const NONE: Reg = 0xff;
/// The registers given away, the first ones first: those that no thunk
/// changes and that have short encodings.
const POOL: [Reg; 10] = [4, 5, 6, 3, 2, 1, 0, 10, 11, 12];
/// What `Thunk::Flags` changes.
const LOST: u16 = 0x100f;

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

/// They are in the context.
const WRITTEN: u8 = 0xfe;
/// Nobody will see them.
const DEAD: u8 = 0xff;
const SINCE: u8 = 0x10;

impl Pend {
    const fn state(code: u8) -> Self {
        Pend { code, size: 0, a: [NONE; 2], b: [NONE; 2], r: [NONE; 2], imm: 0, n: 0 }
    }
    fn pins(&self) -> u16 {
        let bit = |r: Reg| if r == NONE { 0 } else { 1 << r };
        bit(self.a[0]) | bit(self.a[1]) | bit(self.b[0]) | bit(self.b[1])
    }
}

/// A branch to code behind the block's path.
#[derive(Clone, Copy, Debug)]
pub struct Site {
    at: u16,
    /// Bit 15: a miss; else the instructions done, the target `value`.
    what: u16,
    point: u16,
    info: u16,
    back: u16,
    value: i32,
    flags: Pend,
}

impl Site {
    pub const EMPTY: Site =
        Site { at: 0, what: 0, point: 0, info: 0, back: 0, value: 0, flags: Pend::state(DEAD) };
}

const MISS: u16 = 1 << 15;

/// Room for a translation, too large for a small stack.
pub struct Scratch {
    pub code: [Decoded; LONGEST],
    pub sites: [Site; SITES],
}

impl Scratch {
    pub const NEW: Scratch =
        Scratch { code: [Decoded::EMPTY; LONGEST], sites: [Site::EMPTY; SITES] };
}

/// An operand that may be a constant.
#[derive(Clone, Copy)]
enum Val {
    R(Reg),
    I(u32),
}

/// A memory operand's address.
#[derive(Clone, Copy)]
enum Ea {
    /// Bits 0-31; the upper half is the block's.
    Const(u32),
    Dyn {
        lo: Reg,
        /// None: 0.
        hi: Option<Reg>,
        disp: i32,
        stack: bool,
    },
}

/// Where an operand's bytes are: `base` + `index` or `offset`.
#[derive(Clone, Copy)]
struct Place {
    base: Reg,
    index: Reg,
    offset: u32,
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
            // An access may leave the block before the instruction.
            _ if memory(&d) => true,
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
        _ => Effect::None,
    }
}

fn memory(d: &Fields) -> bool {
    use Kind::*;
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
    )
}

/// Whether there is code for the instruction, given that somebody may see
/// the flags it leaves.
fn native(d: &Fields, need: bool) -> bool {
    use Kind::*;
    match d.kind {
        Slow | Cmpxchg16 | MovRI64 | BtRR4 | BtRR8 | BtRI4 | BtRI8 => false,
        AluRR4 | AluRR8 | AluRI4 | AluRI8 | AluRM4 | AluRM8 => !need || !matches!(d.op(), 2 | 3),
        AluMR4 | AluMR8 | AluMI4 | AluMI8 | AluRRN | AluRIN | AluRMN | AluMRN | AluMIN => {
            !matches!(d.op() & 7, 2 | 3)
        }
        // Rotations, and of 8 bytes by CL.
        ShiftRI4 | ShiftRI8 if d.op() < 4 => !need,
        ShiftRC4 if d.op() < 4 => !need,
        ShiftRC8 => d.op() >= 4,
        MulDivR4 => d.op() < 7,
        MulDivR8 => d.op() == 4,
        // Parity is worked out by the interpreter.
        Jcc | SetR | SetM | CmovR4 | CmovR8 | CmovM4 | CmovM8 => d.op() >> 1 != 5,
        _ => true,
    }
}

/// Where the parts are that generated code calls, from the block's start.
pub type Thunks = [i32; COUNT];

pub struct T<'a> {
    a: Asm<'a>,
    rip: u64,
    thunks: Thunks,
    sites: &'a mut [Site; SITES],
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
/// behind room for the header. None: it does not fit.
pub fn translate(
    buf: &mut [u8],
    rip: u64,
    code: &[Decoded],
    sites: &mut [Site; SITES],
    thunks: Thunks,
) -> Option<Made> {
    let mut a = Asm::new(buf);
    a.at = HEADER;
    let mut t = T {
        a,
        rip,
        thunks,
        sites,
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

    fn free(&mut self, r: Reg) {
        self.lock &= !(1 << r);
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
        let two = matches!(p.code, lazy::SUB | lazy::ADD | lazy::IMUL | lazy::OVER);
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
        self.a.imm(LR, u32::from(p.code | p.size << 4) | u32::from(p.n) << 8);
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

    /// Whether `cond` would call `Thunk::Flags`.
    fn far(&self, cc: u8) -> bool {
        let p = &self.flags;
        let carry = matches!(cc >> 1, 1 | 3);
        let zero = cc >> 1 == 2;
        let r = p.r[0] != NONE;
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
        if self.far(cc) {
            self.write_flags();
            self.lose(LOST);
            self.a.bl(self.thunks[Thunk::Flags as usize]);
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

    // --- Memory ----------------------------------------------------------------------

    /// `d`'s memory operand.
    fn ea(&mut self, d: &Fields) -> Ea {
        let (base, index) = (d.parts >> 4 & 31, d.parts >> 9 & 31);
        let scale = (d.parts >> 14 & 3) as u8;
        if base == BASE_RIP && index == INDEX_NONE {
            return Ea::Const(d.value as u32);
        }
        let before = self.lock;
        let mut lo = NONE;
        let mut hi = None;
        match base {
            BASE_GS => {
                (lo, hi) = (self.alloc(), Some(self.alloc()));
                let at = offset_of!(Cpu, gs_base) as u32;
                self.a.pair(true, lo, hi.unwrap_or(0), CPU, at);
            }
            BASE_NONE | BASE_RIP => {}
            g => {
                let g = g as usize;
                if self.is_zero(half(g, 1)) {
                    lo = self.half(half(g, 0));
                } else {
                    let r = self.both(g);
                    (lo, hi) = (r[0], Some(r[1]));
                }
            }
        }
        if index != INDEX_NONE {
            let i = index as usize;
            let known = self.is_zero(half(i, 1));
            let (il, ih) = if known {
                (self.half(half(i, 0)), None)
            } else {
                let r = self.both(i);
                (r[0], Some(r[1]))
            };
            let shifted =
                |r: Reg| if scale == 0 { Op2::R(r) } else { Op2::S(r, Shift::Lsl, scale) };
            // The index' upper half.
            let mut upper = ih.map(Op2::R);
            if scale != 0 {
                self.a.shift(Shift::Lsr, false, LR, il, 32 - scale);
                if let Some(ih) = ih {
                    self.a.alu(Alu::Orr, false, LR, LR, shifted(ih));
                }
                upper = Some(Op2::R(LR));
            }
            let l = self.alloc();
            let h = self.alloc();
            if lo == NONE {
                self.a.shift(Shift::Lsl, false, l, il, scale);
                match upper {
                    Some(Op2::R(r)) => self.a.mov(h, r),
                    _ => self.a.imm(h, 0),
                }
            } else {
                self.a.alu(Alu::Add, true, l, lo, shifted(il));
                match (hi, upper) {
                    (Some(hi), u) => self.a.alu(Alu::Adc, false, h, hi, u.unwrap_or(Op2::I(0))),
                    (None, Some(Op2::R(r))) => self.a.alu(Alu::Adc, false, h, r, Op2::I(0)),
                    (None, _) => {
                        self.a.keep = true;
                        self.a.imm(h, 0);
                        self.a.keep = false;
                        self.a.alu(Alu::Adc, false, h, h, Op2::I(0));
                    }
                }
            }
            (lo, hi) = (l, Some(h));
            self.lock = before | 1 << l | 1 << h;
        } else if lo == NONE {
            // An absolute address.
            lo = self.alloc();
            self.a.imm(lo, d.value as u32);
            hi = (d.value < 0).then(|| {
                let h = self.alloc();
                self.a.imm(h, u32::MAX);
                h
            });
            return Ea::Dyn { lo, hi, disp: 0, stack: false };
        }
        let stack = base == RSP as u32 && index == INDEX_NONE;
        Ea::Dyn { lo, hi, disp: d.value, stack }
    }

    /// The page of the operand is at hand for `size` bytes, or the block is
    /// left. The flags are lost, and LR.
    fn check(&mut self, ea: Ea, write: bool, size: u32) -> Place {
        self.a.keep = false;
        let table = if write { AT_WRITES } else { AT_READS };
        match ea {
            Ea::Const(low) => {
                let (page, offset) = (low & !0xfff, low & 0xfff);
                let (e, t) = (self.alloc(), self.alloc());
                let back = self.a.at;
                let slot = table + (low >> 12 & 7) * 16;
                let high = (self.rip >> 32) as u32;
                if offset + size > 0x1000 {
                    // Never in one page.
                    self.a.cmp(0, Op2::R(0));
                    self.miss(Cond::Eq, back, MISS_ODD | MISS_CONST, low as i32);
                    return Place { base: e, index: NONE, offset };
                }
                self.a.pair(true, t, LR, CTX, slot);
                self.a.imm(e, page);
                self.a.alu(Alu::Sub, false, t, t, Op2::R(e));
                if modified(high).is_some() {
                    self.a.alu(Alu::Eor, false, LR, LR, Op2::I(high));
                } else {
                    self.a.imm(e, high);
                    self.a.alu(Alu::Eor, false, LR, LR, Op2::R(e));
                }
                self.a.alu(Alu::Orr, true, LR, LR, Op2::R(t));
                let info = MISS_CONST | if write { MISS_WRITE } else { 0 };
                self.miss(Cond::Ne, back, info, low as i32);
                self.a.mem(Mem::Ldr, e, CTX, slot + 8);
                self.free(t);
                Place { base: e, index: NONE, offset }
            }
            Ea::Dyn { mut lo, mut hi, mut disp, stack } => {
                if disp.abs() > REACH {
                    let (l, h) = (self.alloc(), self.alloc());
                    let from = match hi {
                        Some(h) => h,
                        None => {
                            self.a.imm(h, 0);
                            h
                        }
                    };
                    self.add_const([l, h], [lo, from], disp);
                    (lo, hi, disp) = (l, Some(h), 0);
                }
                let (e, t) = (self.alloc(), self.alloc());
                let back = self.a.at;
                let (base, at) = if stack {
                    (CTX, AT_STACK)
                } else {
                    self.a.field(false, e, lo, 12, 3);
                    self.a.alu(Alu::Add, false, e, CTX, Op2::S(e, Shift::Lsl, 4));
                    (e, table)
                };
                self.a.pair(true, t, LR, base, at);
                self.a.alu(Alu::Sub, false, t, lo, Op2::R(t));
                if disp.abs() < 4096 {
                    self.a.addw(t, t, disp);
                } else {
                    // Two steps of 12 bits.
                    let first = disp.signum() * 4095;
                    self.a.addw(t, t, first);
                    self.a.addw(t, t, disp - first);
                    self.a.bad |= (disp - first).abs() > 4095;
                }
                if size == 1 {
                    if let Some(hi) = hi {
                        self.a.alu(Alu::Eor, false, LR, LR, Op2::R(hi));
                    }
                    self.a.alu(Alu::Orr, true, LR, LR, Op2::S(t, Shift::Lsr, 12));
                } else {
                    self.a.cmp(t, Op2::I(LIMIT));
                    self.a.it(Cond::Ls, &[]);
                    self.a.cmp(LR, hi.map_or(Op2::I(0), Op2::R));
                }
                let info = u16::from(lo)
                    | u16::from(hi.unwrap_or(15)) << 4
                    | if write { MISS_WRITE } else { 0 }
                    | if stack { MISS_STACK } else { 0 };
                self.miss(Cond::Ne, back, info, disp);
                self.a.mem(Mem::Ldr, e, base, at + 8);
                Place { base: e, index: t, offset: 0 }
            }
        }
    }

    fn miss(&mut self, c: Cond, back: usize, info: u16, value: i32) {
        let at = self.a.b_if(c);
        let point = self.place << 6 | self.done;
        self.site(Site {
            at: at as u16,
            what: MISS,
            point,
            info,
            back: (back / 2) as u16,
            value,
            flags: self.flags,
        });
    }

    fn site(&mut self, s: Site) {
        match self.sites.get_mut(self.count) {
            Some(to) => *to = s,
            None => self.a.bad = true,
        }
        self.count += 1;
    }

    /// `p` with an offset that a second access can add to.
    fn flat(&mut self, p: Place) -> Place {
        if p.index == NONE {
            return p;
        }
        self.a.alu(Alu::Add, false, p.base, p.base, Op2::R(p.index));
        self.free(p.index);
        Place { base: p.base, index: NONE, offset: 0 }
    }

    fn move_one(&mut self, what: Mem, r: Reg, p: Place, more: u32) {
        if p.index == NONE {
            self.a.mem(what, r, p.base, p.offset + more);
        } else {
            self.a.mem_at(what, r, p.base, p.index);
        }
    }

    /// Loads 1 << `size` bytes, zeros above them, and gives up `p`.
    fn load(&mut self, p: Place, size: u8) -> [Reg; 2] {
        if size == 3 {
            let p = self.flat(p);
            let l = self.alloc();
            self.move_one(Mem::Ldr, l, p, 0);
            self.move_one(Mem::Ldr, p.base, p, 4);
            return [l, p.base];
        }
        let what = [Mem::Ldrb, Mem::Ldrh, Mem::Ldr][usize::from(size)];
        self.move_one(what, p.base, p, 0);
        if p.index != NONE {
            self.free(p.index);
        }
        [p.base, NONE]
    }

    /// The same, `p` staying (`flat`).
    fn peek(&mut self, p: Place, size: u8) -> [Reg; 2] {
        let l = self.alloc();
        if size == 3 {
            let h = self.alloc();
            self.move_one(Mem::Ldr, l, p, 0);
            self.move_one(Mem::Ldr, h, p, 4);
            return [l, h];
        }
        self.move_one([Mem::Ldrb, Mem::Ldrh, Mem::Ldr][usize::from(size)], l, p, 0);
        [l, NONE]
    }

    /// Stores 1 << `size` bytes. LR is changed.
    fn store(&mut self, p: Place, size: u8, v: [Val; 2]) {
        let one = |t: &mut Self, what, v, p, more| match v {
            Val::R(r) => t.move_one(what, r, p, more),
            Val::I(i) => {
                t.a.imm(LR, i);
                t.move_one(what, LR, p, more);
            }
        };
        if size == 3 {
            let p = self.flat(p);
            one(self, Mem::Str, v[0], p, 0);
            one(self, Mem::Str, v[1], p, 4);
        } else {
            one(self, [Mem::Strb, Mem::Strh, Mem::Str][usize::from(size)], v[0], p, 0);
        }
    }

    /// The immediate beside a memory operand. None: it does not fit in
    /// what was decoded.
    fn beside(d: &Fields) -> Option<i32> {
        (d.small() != WIDE).then(|| d.small())
    }

    // --- Leaving the block --------------------------------------------------------------

    /// Behind a BL that leaves: how far the block's start is.
    fn tail(&mut self) {
        self.a.half((self.a.at / 2) as u16);
    }

    fn step(&mut self, d: &Fields) {
        self.write_flags();
        self.pend(Pend::state(WRITTEN));
        self.a.bl(self.thunks[Thunk::Step as usize]);
        self.tail();
        self.a.half(self.place << 6 | self.done);
        self.a.half(d.len.into());
        self.lose(u16::MAX);
        self.at = [NONE; 32];
        self.zeros = 0;
    }

    /// Takes the instructions done off the count; `check`: the flags say
    /// whether any are left.
    fn count(&mut self, done: u16, check: bool) {
        if done != 0 {
            self.a.alu(Alu::Sub, true, LEFT, LEFT, Op2::I(done.into()));
        } else if check {
            self.a.cmp(LEFT, Op2::I(0));
        }
    }

    /// To the code at `target` (its upper half is the block's), with
    /// `flags` pending, `done` instructions done. A way back looks at the
    /// count: so no circle goes without.
    fn exit(&mut self, target: u32, done: u16, flags: Pend) {
        self.save(flags);
        let back = target <= (self.rip as u32).wrapping_add(self.place.into());
        self.count(done, back);
        let spent = back.then(|| self.a.b_if_short(Cond::Le));
        match self.exits.get_mut(self.links) {
            Some(e) => *e = self.a.at as u16,
            None => self.a.bad = true,
        }
        self.links += 1;
        self.a.bl(self.thunks[Thunk::Link as usize]);
        self.tail();
        self.a.word(target);
        if let Some(spent) = spent {
            self.a.land_short(spent);
            self.a.bl(self.thunks[Thunk::Stop as usize]);
            self.tail();
            self.a.word(target);
        }
    }

    /// To the address in `to`.
    fn jump(&mut self, to: [Reg; 2]) {
        self.save(self.flags);
        self.a.keep = false;
        self.count(self.done + 1, false);
        if to[1] == 0 {
            self.a.mov(LR, to[1]);
            self.a.mov(0, to[0]);
            self.a.mov(1, LR);
        } else {
            self.a.mov(0, to[0]);
            self.a.mov(1, to[1]);
        }
        self.a.b_w(self.thunks[Thunk::Jump as usize]);
    }

    /// The code the sites branch to, and the block's end.
    fn finish(mut self) -> Option<Made> {
        self.a.keep = false;
        for i in 0..self.count {
            let s = *self.sites.get(i)?;
            self.a.land(s.at.into());
            if s.what & MISS == 0 {
                self.place = s.point;
                self.exit(s.value as u32, s.what, s.flags);
                continue;
            }
            self.save(s.flags);
            self.a.bl(self.thunks[Thunk::Miss as usize]);
            self.tail();
            self.a.half(s.point);
            self.a.half(s.info);
            self.a.half(s.back);
            self.a.half(s.value as u16);
            if s.info & MISS_CONST != 0 {
                self.a.half((s.value >> 16) as u16);
            }
        }
        for i in 0..self.links {
            self.a.half(*self.exits.get(i)?);
        }
        (!self.a.bad).then_some(Made { len: self.a.at, exits: self.links })
    }

    // --- The stack ------------------------------------------------------------------------

    fn rsp(&mut self, disp: i32) -> Ea {
        let r = self.both(RSP);
        Ea::Dyn { lo: r[0], hi: Some(r[1]), disp, stack: true }
    }

    fn move_rsp(&mut self, by: i32) {
        let s = self.both(RSP);
        let d = [self.dest(half(RSP, 0)), self.dest(half(RSP, 1))];
        self.add_const(d, s, by);
        self.set(RSP, d.map(Some));
    }

    fn push(&mut self, v: [Val; 2]) {
        let ea = self.rsp(-8);
        let p = self.check(ea, true, 8);
        self.store(p, 3, v);
        self.move_rsp(-8);
    }

    fn pop(&mut self) -> [Reg; 2] {
        let ea = self.rsp(0);
        let p = self.check(ea, false, 8);
        let v = self.load(p, 3);
        self.move_rsp(8);
        v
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
                    _ => {
                        let p = self.find(d, false, size);
                        self.load(p, size).map(Val::R)
                    }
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
                let b = match d.kind {
                    AluMR8 => self.vals(reg, true),
                    AluMR4 => [self.val(half(reg, 0)), Val::I(0)],
                    AluMRN => [Val::R(self.get_n(reg, d.wide())), Val::I(0)],
                    AluMIN => mask_n(d.small()),
                    _ => match Self::beside(d) {
                        Some(i) => sext(i),
                        None => return self.odd(d),
                    },
                };
                let cmp = op & 7 == 7;
                let p = self.find(d, !cmp, size);
                if cmp {
                    let a = self.load(p, size);
                    self.arith(7, size, a, b, need, None);
                } else {
                    let p = self.flat(p);
                    let a = self.peek(p, size);
                    if let Some(r) = self.arith(op & 7, size, a, b, need, None) {
                        self.store(p, size, r.map(|r| r.map_or(Val::I(0), Val::R)));
                    }
                }
            }
            AluRRN | AluRIN | AluRMN => {
                let to = if d.kind == AluRMN { reg } else { rm };
                let b = match d.kind {
                    AluRRN => [Val::R(self.get_n(reg, d.wide())), Val::I(0)],
                    AluRIN => mask_n(d.value),
                    _ => {
                        let p = self.find(d, false, n);
                        [Val::R(self.load(p, n)[0]), Val::I(0)]
                    }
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
            MovRM4 | MovRM8 => {
                let size = if d.kind == MovRM4 { 2 } else { 3 };
                let p = self.find(d, false, size);
                let v = self.load(p, size);
                self.set(reg, [Some(v[0]), (size == 3).then_some(v[1])]);
            }
            MovMR4 | MovMR8 | MovMI4 | MovMI8 | MovMRN | MovMIN => {
                let size = match d.kind {
                    MovMR4 | MovMI4 => 2,
                    MovMR8 | MovMI8 => 3,
                    _ => n,
                };
                let v = match d.kind {
                    MovMR4 | MovMRN => [Val::R(self.half(half(reg, 0))), Val::I(0)],
                    MovMR8 => self.vals(reg, true),
                    MovMIN => mask_n(d.small()),
                    _ => match Self::beside(d) {
                        Some(i) => sext(i),
                        None => return self.odd(d),
                    },
                };
                let p = self.find(d, true, size);
                self.store(p, size, v);
            }
            MovRRN | MovRIN | MovRMN => {
                let v = match d.kind {
                    MovRRN => self.half(half(reg, 0)),
                    MovRIN => {
                        let r = self.alloc();
                        self.a.imm(r, d.value as u32 & d.mask_n());
                        r
                    }
                    _ => {
                        let p = self.find(d, false, n);
                        self.load(p, n)[0]
                    }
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
                        ZX1 => Mem::Ldrb,
                        ZX2 => Mem::Ldrh,
                        SX1 => Mem::Ldrsb,
                        SX4 => Mem::Ldr,
                        _ => Mem::Ldrsh,
                    };
                    let size = match how {
                        ZX1 | SX1 => 0,
                        SX4 => 2,
                        _ => 1,
                    };
                    let p = self.find(d, false, size);
                    self.move_one(what, p.base, p, 0);
                    p.base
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
                let v = self.vals(rm, true);
                self.push(v);
            }
            PushI => self.push(sext(d.value)),
            PushM => {
                let p = self.find(d, false, 3);
                let v = self.load(p, 3).map(Val::R);
                self.push(v);
            }
            PopR => {
                let v = self.pop();
                self.set(rm, v.map(Some));
            }
            Leave => {
                let r = self.both(RBP);
                let ea = Ea::Dyn { lo: r[0], hi: Some(r[1]), disp: 0, stack: true };
                let p = self.check(ea, false, 8);
                let v = self.load(p, 3);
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
                    point: self.place,
                    value: d.value,
                    flags: self.flags,
                    ..Site::EMPTY
                });
                return true;
            }
            Jmp => {
                self.exit(d.value as u32, self.done + 1, self.flags);
                return false;
            }
            Call => {
                self.push([Val::I(next), Val::I((self.rip >> 32) as u32)]);
                self.exit(d.value as u32, self.done + 1, self.flags);
                return false;
            }
            JmpR | JmpM | CallR | CallM => {
                let to = if matches!(d.kind, JmpR | CallR) {
                    self.both(rm)
                } else {
                    let p = self.find(d, false, 3);
                    self.load(p, 3)
                };
                let to = if matches!(d.kind, CallR | CallM) {
                    // CALL RSP goes where it pointed before.
                    let to = if rm == RSP && d.kind == CallR {
                        let t = [self.alloc(), self.alloc()];
                        self.a.mov(t[0], to[0]);
                        self.a.mov(t[1], to[1]);
                        t
                    } else {
                        to
                    };
                    self.push([Val::I(next), Val::I((self.rip >> 32) as u32)]);
                    to
                } else {
                    to
                };
                self.jump(to);
                return false;
            }
            Ret => {
                let to = self.pop();
                self.jump(to);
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
                let p = self.find(d, true, size);
                let p = self.flat(p);
                let a = self.peek(p, size);
                let r = self.unary(op, size, a, need, None);
                self.store(p, size, r.map(|r| r.map_or(Val::I(0), Val::R)));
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
                let Some(i) = Self::beside(d) else { return self.odd(d) };
                let p = self.find(d, false, 2);
                let a = self.load(p, 2);
                self.test(2, a, [Val::I(i as u32), Val::I(0)], false, need);
            }
            TestRRN | TestRIN | TestMIN => {
                let a = if d.kind == TestMIN {
                    let p = self.find(d, false, n);
                    self.load(p, n)[0]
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
                    ImulRM4 | ImulRM8 => {
                        let p = self.find(d, false, size);
                        self.load(p, size)
                    }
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
                let back = self.a.at;
                self.a.cmp(by, Op2::I(0));
                self.miss(Cond::Eq, back, MISS_ODD, 0);
                self.a.udiv(q, a, by);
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
                    let p = self.find(d, true, 0);
                    self.store(p, 0, [Val::R(r), Val::I(0)]);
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
            MovXM | MovXMA | MovMX | MovMXA => {
                let write = matches!(d.kind, MovMX | MovMXA);
                let p = self.find(d, write, 4);
                if matches!(d.kind, MovXMA | MovMXA) {
                    self.aligned(p);
                }
                let p = self.flat(p);
                let (l, h) = (self.alloc(), self.alloc());
                for at in [0, 8] {
                    if write {
                        self.a.pair(true, l, h, CPU, xmm(reg) + at);
                        self.move_one(Mem::Str, l, p, at);
                        self.move_one(Mem::Str, h, p, at + 4);
                    } else {
                        self.move_one(Mem::Ldr, l, p, at);
                        self.move_one(Mem::Ldr, h, p, at + 4);
                        self.a.pair(false, l, h, CPU, xmm(reg) + at);
                    }
                }
            }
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
                        self.a.pair(false, a[0], a[1], CPU, xmm(reg) + at);
                    }
                }
            }
            MovXM4 | MovXM8 | MovXR4 | MovXR8 => {
                let long = matches!(d.kind, MovXM8 | MovXR8);
                let size = if long { 3 } else { 2 };
                let v = match d.kind {
                    MovXM4 | MovXM8 => {
                        let p = self.find(d, false, size);
                        self.load(p, size)
                    }
                    MovXR8 => self.both(rm),
                    _ => [self.half(half(rm, 0)), NONE],
                };
                let z = self.zero();
                self.a.pair(false, v[0], if long { v[1] } else { z }, CPU, xmm(reg));
                self.a.pair(false, z, z, CPU, xmm(reg) + 8);
            }
            MovMX4 | MovMX8 | MovRX4 | MovRX8 => {
                let long = matches!(d.kind, MovMX8 | MovRX8);
                let l = self.alloc();
                let h = if long { self.alloc() } else { NONE };
                if long {
                    self.a.pair(true, l, h, CPU, xmm(reg));
                } else {
                    self.a.mem(Mem::Ldr, l, CPU, xmm(reg));
                }
                if matches!(d.kind, MovRX4 | MovRX8) {
                    self.set(rm, [Some(l), long.then_some(h)]);
                } else {
                    let size = if long { 3 } else { 2 };
                    let p = self.find(d, true, size);
                    self.store(p, size, [Val::R(l), if long { Val::R(h) } else { Val::I(0) }]);
                }
            }
            // `native` says no.
            Slow | Cmpxchg16 | MovRI64 | BtRR4 | BtRR8 | BtRI4 | BtRI8 => return self.odd(d),
        }
        self.done += 1;
        true
    }

    /// The interpreter's after all. (Only for what `needs` takes for a way
    /// out: the flags are there.)
    fn odd(&mut self, d: &Fields) -> bool {
        self.step(d);
        true
    }

    /// The operand's place, found; the address' own registers are done
    /// with.
    fn find(&mut self, d: &Fields, write: bool, size: u8) -> Place {
        let before = self.lock;
        let ea = self.ea(d);
        let p = self.check(ea, write, 1 << size);
        self.lock = before | 1 << p.base;
        if p.index != NONE {
            self.lock |= 1 << p.index;
        }
        p
    }

    /// 16 bytes in a row that must be aligned: a fault is the
    /// interpreter's to tell.
    fn aligned(&mut self, p: Place) {
        let back = self.a.at;
        if p.index != NONE {
            self.a.tst(p.index, Op2::I(15));
            self.miss(Cond::Ne, back, MISS_ODD, 0);
        } else if p.offset & 15 != 0 {
            self.a.cmp(0, Op2::R(0));
            self.miss(Cond::Eq, back, MISS_ODD, 0);
        }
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
        let mut v = match self.ea(d) {
            Ea::Const(low) => {
                let high = if d.kind == Kind::Lea4 { 0 } else { (self.rip >> 32) as u32 };
                return self.set_const(to, [low, high]);
            }
            Ea::Dyn { lo, hi, disp: 0, .. } => [Some(lo), hi],
            Ea::Dyn { lo, hi, disp, .. } => {
                let a = [lo, hi.unwrap_or_else(|| self.zero())];
                let r = [self.dest(half(to, 0)), self.dest(half(to, 1))];
                self.add_const(r, a, disp);
                r.map(Some)
            }
        };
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
            if self.far(cc) {
                return self.odd(d);
            }
            let p = self.find(d, false, size);
            v = self.load(p, size);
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
        let v = if size == 3 { self.both(reg) } else { [self.half(half(reg, 0)), NONE] };
        let p = self.find(d, true, size);
        let p = self.flat(p);
        let a = self.peek(p, size);
        let long = size == 3;
        let vals = |r: [Reg; 2]| [Val::R(r[0]), if long { Val::R(r[1]) } else { Val::I(0) }];
        let opt = |r: [Reg; 2]| [Some(r[0]), long.then_some(r[1])];
        match d.kind {
            XchgMR4 | XchgMR8 => {
                self.store(p, size, vals(v));
                self.set(reg, opt(a));
            }
            XaddMR4 | XaddMR8 => {
                if let Some(r) = self.arith(0, size, a, vals(v), need, None) {
                    self.store(p, size, r.map(|r| r.map_or(Val::I(0), Val::R)));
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
                self.store(p, size, vals(v));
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
                for h in 0..2 {
                    self.moved(half(RAX, h), None);
                    self.zeros &= !(1 << half(RAX, h));
                }
            }
        }
    }
}

fn xmm(i: usize) -> u32 {
    (offset_of!(Cpu, xmm) + 16 * i) as u32
}
