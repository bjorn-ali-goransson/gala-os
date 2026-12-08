//! The translator: a block of x86-64 code (decoded by the interpreter's
//! decoder, `x64emu::decode`) into A64 words in a caller's buffer, with
//! a side table of its guest instructions (`Point`: where each starts in
//! the host code, and C's polarity there) for the kernel's fault mapping
//! (ARCHITECTURE "The x64 JIT on ARM64").
//!
//! Rules every instruction's translation keeps:
//! - Its memory accesses come before any change to the guest state
//!   (x0-x15, NZCV, x19-x21): values are computed into temporaries,
//!   stored, then the flags are set. A fault inside it therefore leaves
//!   the state before it, which its `Point` names.
//! - C's polarity is tracked (`inv`: after SUBS, ARM's C is x86's CF
//!   inverted) and turned back to x86's at every exit; a polarity flip
//!   (CFINV) comes after the instruction's memory accesses.
//! - The flags come out as the interpreter computes them (`x64emu::flags`),
//!   undefined ones included (AF after a logical operation is 0).
//! - What it cannot translate exactly is left to the interpreter: the
//!   block ends there with an INTERP exit (`Block::stop` names it), or,
//!   if it is the first, the block is refused (`Refused::Interpret`).

use x64emu::decode::{self, Insn, Map, Mem, Seg};

use crate::a64::{self, Asm, Cond, Full, R, Shift, Size, W, XZR};
use crate::regs::{
    self, AF_SRC, BUDGET, OTHER, PF_SRC, RIP, SCRATCH, T0, T1, T2, T3, T4, TABLE, TEB, exit, gpr,
};

/// Where the translator reads the guest's code: up to 15 bytes at `rip`
/// the program may execute (fewer before a page it may not).
pub trait Code {
    fn fetch(&mut self, rip: u64, buf: &mut [u8; 15]) -> usize;
}

/// What the processor offers the translated code.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// FEAT_FlagM: CFINV (else MRS/EOR/MSR).
    pub flagm: bool,
    /// The most guest instructions in a block.
    pub max_insns: u32,
    /// Blocks made to be chained (`Block::entry`, `Block::links`): a
    /// checked entry for the indirect-branch table, the budget at the
    /// entry, patchable direct exits, indirect exits through the table.
    pub chain: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { flagm: true, max_insns: 64, chain: false }
    }
}

/// A direct exit of a chained block: the word at `patch` is a NOP the
/// kernel may make a `B` to the entry of the block at `target`; `svc`
/// is the exit's own `svc NEXT` (the word an unlinked exit stops at).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub patch: u32,
    pub svc: u32,
    pub target: u64,
}

/// The most direct exits of a block (Jcc's two).
pub const MAX_LINKS: usize = 2;

/// A guest instruction's place in a block (the side table).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Point {
    /// Its first host instruction, in words from the block's start.
    pub host: u32,
    /// Its offset from the block's first guest instruction.
    pub guest: u32,
    /// C is x86's CF inverted when it starts.
    pub inverted: bool,
}

/// The point a host instruction at word `host` belongs to: the last that
/// starts at or before it.
pub fn locate(points: &[Point], host: u32) -> Option<&Point> {
    let n = points.partition_point(|p| p.host <= host);
    n.checked_sub(1).map(|i| &points[i])
}

/// The instruction a block left to the interpreter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop {
    pub bytes: [u8; 15],
    pub len: u8,
}

/// A translated block.
#[derive(Clone, Copy, Debug)]
pub struct Block {
    /// Host words written.
    pub words: usize,
    /// Guest instructions translated (and `points` written).
    pub insns: u32,
    /// Guest bytes they take.
    pub guest_len: u32,
    /// The instruction the block ends at for the interpreter, if any.
    pub stop: Option<Stop>,
    /// Chained (`Options::chain`): where a direct branch enters, in
    /// words (word 0 is the checked entry the table holds: x16 must be
    /// the block's rip there), and its direct exits.
    pub entry: u32,
    pub links: [Option<Link>; MAX_LINKS],
}

/// Why no block was made at a rip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The first instruction is the interpreter's (its bytes; `len` 0
    /// when it did not decode).
    Interpret(Stop),
    /// Its bytes cannot be fetched (the interpreter raises the fault).
    Fetch,
    /// The buffers are too small for one instruction.
    NoRoom,
}

/// The longest translation of one instruction, and of the exits after
/// it, in words: a block stops before an instruction when less is left.
const MAX_INSN_WORDS: usize = 48;
const MAX_EXIT_WORDS: usize = 24;
/// A chained block's entry (the check of x16, the budget) and its stubs
/// (the budget's exit, the check's miss).
const CHAIN_WORDS: usize = 16;

/// An instruction the translator leaves to the interpreter.
#[derive(Clone, Copy, Debug)]
struct Unsupported;

impl From<Full> for Unsupported {
    fn from(_: Full) -> Self {
        Unsupported
    }
}

type Tr = Result<Flow, Unsupported>;

/// What follows an instruction.
enum Flow {
    Next,
    /// The block ended (its exits are written).
    End,
}

/// The ALU operations of the 00-3F and 80-83 groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alu {
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Cmp,
}

impl Alu {
    fn from(n: u8) -> Alu {
        [Alu::Add, Alu::Or, Alu::Adc, Alu::Sbb, Alu::And, Alu::Sub, Alu::Xor, Alu::Cmp]
            [usize::from(n & 7)]
    }
    fn logic(self) -> bool {
        matches!(self, Alu::Or | Alu::And | Alu::Xor)
    }
    /// Its result is not written (CMP; TEST is `And` without a write).
    fn writes(self) -> bool {
        self != Alu::Cmp
    }
}

/// Where an operand is.
#[derive(Clone, Copy, Debug)]
enum Loc {
    /// A general register (x86 number with REX; for byte operands, see
    /// `byte_reg`).
    Reg(u8),
    /// Memory at the address in T0.
    Mem,
}

fn width(size: u8) -> W {
    if size == 8 { W::X64 } else { W::W32 }
}

fn mask(size: u8) -> u64 {
    x64emu::flags::mask(size)
}

struct Translator<'a> {
    a: Asm<'a>,
    /// C is x86's CF inverted.
    inv: bool,
    opt: Options,
    /// Chained: the words patched at the end (the check's branch, the
    /// budget's subtraction and test), where the entry is, the links.
    check: usize,
    entry: usize,
    links: [Option<Link>; MAX_LINKS],
}

/// Translates the block at `rip` into `out`, its points into `points`.
pub fn translate(
    code: &mut impl Code,
    rip: u64,
    out: &mut [u32],
    points: &mut [Point],
    opt: Options,
) -> Result<Block, Refused> {
    let mut t =
        Translator { a: Asm::new(out), inv: false, opt, check: 0, entry: 0, links: [None; 2] };
    let reserve = if opt.chain { CHAIN_WORDS } else { 0 };
    if opt.chain {
        t.chain_entry(rip).map_err(|_| Refused::NoRoom)?;
    }
    let mut at = rip;
    let mut insns: u32 = 0;
    loop {
        let mut bytes = [0u8; 15];
        let n = code.fetch(at, &mut bytes);
        let first = insns == 0;
        let room = t.a.room() >= MAX_INSN_WORDS + MAX_EXIT_WORDS + reserve
            && (insns as usize) < points.len();
        let same_page = (at ^ rip) >> 12 == 0;
        if !first && (!room || !same_page || insns >= opt.max_insns) {
            t.exit_to(at, exit::NEXT).map_err(|_| Refused::NoRoom)?;
            return t.block(rip, insns, at - rip, None);
        }
        if !room {
            return Err(Refused::NoRoom);
        }
        let insn = match decode::decode(&bytes[..n]) {
            Ok(i) => i,
            Err(decode::DecodeError::Truncated(k)) if k >= n && n < 15 => {
                // The rest is on a page the program may not execute: the
                // interpreter raises its fault.
                if first {
                    return Err(Refused::Fetch);
                }
                t.exit_to(at, exit::INTERP).map_err(|_| Refused::NoRoom)?;
                return t.block(rip, insns, at - rip, None);
            }
            Err(_) => {
                let stop = Stop { bytes, len: 0 };
                if first {
                    return Err(Refused::Interpret(stop));
                }
                t.exit_to(at, exit::INTERP).map_err(|_| Refused::NoRoom)?;
                return t.block(rip, insns, at - rip, Some(stop));
            }
        };
        let next = at + u64::from(insn.len);
        let (start, inv) = (t.a.len(), t.inv);
        points[insns as usize] =
            Point { host: start as u32, guest: (at - rip) as u32, inverted: inv };
        match t.insn(&insn, at, next) {
            Ok(Flow::Next) => {
                insns += 1;
                at = next;
            }
            Ok(Flow::End) => return t.block(rip, insns + 1, next - rip, None),
            Err(Unsupported) => {
                t.a.truncate(start);
                t.inv = inv;
                // Its exits went with its words.
                for l in &mut t.links {
                    if l.is_some_and(|l| l.patch as usize >= start) {
                        *l = None;
                    }
                }
                let stop = Stop { bytes, len: insn.len };
                if first {
                    return Err(Refused::Interpret(stop));
                }
                t.exit_to(at, exit::INTERP).map_err(|_| Refused::NoRoom)?;
                return t.block(rip, insns, at - rip, Some(stop));
            }
        }
    }
}

impl Translator<'_> {
    /// The block's end: chained, its stubs written and its entry
    /// patched with its instruction count.
    fn block(
        &mut self,
        rip: u64,
        insns: u32,
        guest_len: u64,
        stop: Option<Stop>,
    ) -> Result<Block, Refused> {
        if self.opt.chain {
            self.chain_exit(rip, insns).map_err(|_| Refused::NoRoom)?;
        }
        Ok(Block {
            words: self.a.len(),
            insns,
            guest_len: guest_len as u32,
            stop,
            entry: self.entry as u32,
            links: self.links,
        })
    }

    /// A chained block's entry: the check the table's lookup lands on
    /// (x16 must be this block's rip, else the miss stub), then the
    /// direct entry: the budget less the block's instructions, the
    /// budget's exit when that is negative (both patched by
    /// `chain_exit`). No flag is touched: NZCV holds x86's flags.
    fn chain_entry(&mut self, rip: u64) -> Result<(), Unsupported> {
        self.a.mov_imm(SCRATCH, rip)?;
        self.e(a64::eor_reg(W::X64, SCRATCH, SCRATCH, RIP))?;
        self.check = self.a.len();
        self.e(0)?;
        self.entry = self.a.len();
        self.e(0)?;
        self.e(0)
    }

    /// A chained block's stubs: the budget's exit (the count added back,
    /// x16 the block's rip: nothing of it ran) and the check's miss (x16
    /// is the rip looked up), and the entry's words patched.
    fn chain_exit(&mut self, rip: u64, insns: u32) -> Result<(), Unsupported> {
        let budget = self.a.len();
        self.e(a64::add_imm(W::X64, BUDGET, BUDGET, insns))?;
        self.a.mov_imm(RIP, rip)?;
        self.e(a64::svc(exit::BUDGET))?;
        let miss = self.a.len();
        self.e(a64::svc(exit::NEXT))?;
        let (check, entry) = (self.check, self.entry);
        self.a.patch(check, a64::cbnz(W::X64, SCRATCH, (miss - check) as i32));
        self.a.patch(entry, a64::sub_imm(W::X64, BUDGET, BUDGET, insns));
        self.a.patch(entry + 1, a64::tbnz(BUDGET, 63, (budget - entry - 1) as i32));
        Ok(())
    }

    fn e(&mut self, w: u32) -> Result<(), Unsupported> {
        self.a.emit(w).map_err(Unsupported::from)
    }

    // ---- flags ---------------------------------------------------------

    /// Inverts C (and the polarity it is read with).
    fn flip(&mut self) -> Result<(), Unsupported> {
        if self.opt.flagm {
            self.e(a64::CFINV)?;
        } else {
            self.e(a64::mrs_nzcv(SCRATCH))?;
            let c = a64::logical_imm(W::X64, regs::C).ok_or(Unsupported)?;
            self.e(a64::eor_imm(W::X64, SCRATCH, SCRATCH, c))?;
            self.e(a64::msr_nzcv(SCRATCH))?;
        }
        self.inv = !self.inv;
        Ok(())
    }

    fn normal(&mut self) -> Result<(), Unsupported> {
        if self.inv { self.flip() } else { Ok(()) }
    }

    fn inverted(&mut self) -> Result<(), Unsupported> {
        if self.inv { Ok(()) } else { self.flip() }
    }

    /// The A64 condition of x86 condition `cc` (Jcc's low four bits),
    /// flipping C's polarity first where only the inverted one has it
    /// (BE, A); None for P and NP, which NZCV does not hold.
    fn cond(&mut self, cc: u8) -> Result<Option<Cond>, Unsupported> {
        let base = match cc >> 1 {
            0 => Cond::Vs,
            1 => {
                if self.inv {
                    Cond::Cc
                } else {
                    Cond::Cs
                }
            }
            2 => Cond::Eq,
            3 => {
                self.inverted()?;
                Cond::Ls
            }
            4 => Cond::Mi,
            5 => return Ok(None),
            6 => Cond::Lt,
            _ => Cond::Le,
        };
        Ok(Some(if cc & 1 != 0 { base.invert() } else { base }))
    }

    /// `d` = 1 if x86 condition `cc` holds, else 0, without changing the
    /// flags or their polarity.
    fn cond_value(&mut self, cc: u8, d: R) -> Result<(), Unsupported> {
        let negate = cc & 1 != 0;
        let simple = match cc >> 1 {
            0 => Some(Cond::Vs),
            1 => Some(if self.inv { Cond::Cc } else { Cond::Cs }),
            2 => Some(Cond::Eq),
            3 if self.inv => Some(Cond::Ls),
            4 => Some(Cond::Mi),
            6 => Some(Cond::Lt),
            7 => Some(Cond::Le),
            _ => None,
        };
        if let Some(c) = simple {
            return self.e(a64::cset(W::X64, d, if negate { c.invert() } else { c }));
        }
        if cc >> 1 == 3 {
            // BE with C as CF: CF, or 1 where Z.
            self.e(a64::cset(W::X64, d, Cond::Cs))?;
            self.e(a64::csinc(W::X64, d, d, XZR, Cond::Ne))?;
        } else {
            // P: the parity of PF_SRC's low byte, folded into bit 0.
            self.e(a64::eor_shifted(W::X64, d, PF_SRC, PF_SRC, Shift::Lsr, 4))?;
            self.e(a64::eor_shifted(W::X64, d, d, d, Shift::Lsr, 2))?;
            self.e(a64::eor_shifted(W::X64, d, d, d, Shift::Lsr, 1))?;
            self.e(a64::ubfx(W::X64, d, d, 0, 1))?;
            // Odd parity in bit 0: PF is its inverse.
            let one = a64::logical_imm(W::X64, 1).ok_or(Unsupported)?;
            self.e(a64::eor_imm(W::X64, d, d, one))?;
        }
        if negate {
            let one = a64::logical_imm(W::X64, 1).ok_or(Unsupported)?;
            self.e(a64::eor_imm(W::X64, d, d, one))?;
        }
        Ok(())
    }

    /// Sets the flags of `op` on `a` and `b` (zero-extended values of
    /// `size`), its result in `d` (a temporary or the destination; XZR
    /// is not allowed: PF needs the result), AF's and PF's sources, and
    /// C's polarity.
    fn arith(&mut self, op: Alu, size: u8, d: R, a: R, b: R) -> Result<(), Unsupported> {
        if !op.logic() {
            self.e(a64::eor_reg(W::X64, AF_SRC, a, b))?;
        }
        match op {
            Alu::Adc => self.normal()?,
            Alu::Sbb => self.inverted()?,
            _ => {}
        }
        if size >= 4 {
            let w = width(size);
            self.e(match op {
                Alu::Add => a64::adds_reg(w, d, a, b),
                Alu::Sub | Alu::Cmp => a64::subs_reg(w, d, a, b),
                Alu::Adc => a64::adcs(w, d, a, b),
                Alu::Sbb => a64::sbcs(w, d, a, b),
                Alu::And => a64::ands_reg(w, d, a, b),
                Alu::Or => a64::orr_reg(w, d, a, b),
                Alu::Xor => a64::eor_reg(w, d, a, b),
            })?;
            if matches!(op, Alu::Or | Alu::Xor) {
                self.e(a64::ands_reg(w, XZR, d, d))?;
            }
        } else {
            if matches!(op, Alu::Adc | Alu::Sbb) {
                // A carry in at bit 0 does not reach the top: the
                // interpreter's.
                return Err(Unsupported);
            }
            // The operands at the top of a W register: N, Z, C, V come
            // out as the narrow operation's.
            let sh = 32 - 8 * u32::from(size);
            self.e(a64::lsl_imm(W::W32, T3, a, sh))?;
            self.e(a64::lsl_imm(W::W32, T4, b, sh))?;
            self.e(match op {
                Alu::Add => a64::adds_reg(W::W32, T3, T3, T4),
                Alu::Sub | Alu::Cmp => a64::subs_reg(W::W32, T3, T3, T4),
                Alu::And => a64::ands_reg(W::W32, T3, T3, T4),
                Alu::Or => a64::orr_reg(W::W32, T3, T3, T4),
                _ => a64::eor_reg(W::W32, T3, T3, T4),
            })?;
            if matches!(op, Alu::Or | Alu::Xor) {
                self.e(a64::ands_reg(W::W32, XZR, T3, T3))?;
            }
            self.e(a64::lsr_imm(W::W32, d, T3, sh))?;
        }
        self.e(a64::mov_reg(W::X64, PF_SRC, d))?;
        if op.logic() {
            self.e(a64::mov_reg(W::X64, AF_SRC, d))?;
        }
        self.inv = matches!(op, Alu::Sub | Alu::Cmp | Alu::Sbb);
        Ok(())
    }

    /// The flags of a logical result in `res` (`size` bytes): N and Z
    /// from it, C = V = 0, AF 0.
    fn logic_flags(&mut self, size: u8, res: R) -> Result<(), Unsupported> {
        if size >= 4 {
            self.e(a64::ands_reg(width(size), XZR, res, res))?;
        } else {
            let sh = 32 - 8 * u32::from(size);
            self.e(a64::lsl_imm(W::W32, T3, res, sh))?;
            self.e(a64::ands_reg(W::W32, XZR, T3, T3))?;
        }
        self.e(a64::mov_reg(W::X64, PF_SRC, res))?;
        self.e(a64::mov_reg(W::X64, AF_SRC, res))?;
        self.inv = false;
        Ok(())
    }

    /// `d` = `a` op `b` without flags (low `size` bytes meaningful).
    fn value(&mut self, op: Alu, size: u8, d: R, a: R, b: R) -> Result<(), Unsupported> {
        let w = width(size);
        self.e(match op {
            Alu::Add => a64::add_reg(w, d, a, b),
            Alu::Sub | Alu::Cmp => a64::sub_reg(w, d, a, b),
            Alu::And => a64::and_reg(w, d, a, b),
            Alu::Or => a64::orr_reg(w, d, a, b),
            Alu::Xor => a64::eor_reg(w, d, a, b),
            Alu::Adc | Alu::Sbb => return Err(Unsupported),
        })
    }

    /// INC/DEC of `a` into `d`, CF kept (its polarity too).
    fn incdec(&mut self, dec: bool, size: u8, d: R, a: R) -> Result<(), Unsupported> {
        self.e(a64::mrs_nzcv(SCRATCH))?;
        let one = a64::logical_imm(W::X64, 1).ok_or(Unsupported)?;
        self.e(a64::eor_imm(W::X64, AF_SRC, a, one))?;
        if size >= 4 {
            let w = width(size);
            self.e(if dec { a64::subs_imm(w, d, a, 1) } else { a64::adds_imm(w, d, a, 1) })?;
        } else {
            let sh = 32 - 8 * u32::from(size);
            self.e(a64::lsl_imm(W::W32, T3, a, sh))?;
            self.e(a64::movz(W::W32, T4, 1 << (sh - 16), 1))?;
            self.e(if dec {
                a64::subs_reg(W::W32, T3, T3, T4)
            } else {
                a64::adds_reg(W::W32, T3, T3, T4)
            })?;
            self.e(a64::lsr_imm(W::W32, d, T3, sh))?;
        }
        self.e(a64::mov_reg(W::X64, PF_SRC, d))?;
        // C back as it was.
        self.e(a64::mrs_nzcv(T4))?;
        self.e(a64::lsr_imm(W::X64, SCRATCH, SCRATCH, 29))?;
        self.e(a64::bfi(W::X64, T4, SCRATCH, 29, 1))?;
        self.e(a64::msr_nzcv(T4))
    }

    // ---- operands ------------------------------------------------------

    /// The register and byte position of byte register `r` (AH-BH are
    /// bits 8-15 of rax-rbx without a REX prefix).
    fn byte_reg(insn: &Insn, r: u8) -> (R, bool) {
        if insn.rex == 0 && (4..8).contains(&r) { (gpr(r - 4), true) } else { (gpr(r), false) }
    }

    /// The value of the operand at `loc` (`size` bytes, zero-extended in
    /// `tmp`, or the guest register itself where its low bits are all
    /// an A64 operation of that width reads).
    fn get(&mut self, insn: &Insn, loc: Loc, size: u8, tmp: R) -> Result<R, Unsupported> {
        match loc {
            Loc::Reg(r) => match size {
                8 | 4 => Ok(gpr(r)),
                2 => {
                    self.e(a64::ubfx(W::X64, tmp, gpr(r), 0, 16))?;
                    Ok(tmp)
                }
                _ => {
                    let (g, high) = Self::byte_reg(insn, r);
                    self.e(a64::ubfx(W::X64, tmp, g, if high { 8 } else { 0 }, 8))?;
                    Ok(tmp)
                }
            },
            Loc::Mem => {
                self.e(a64::ldar(Size::of(size), tmp, T0))?;
                Ok(tmp)
            }
        }
    }

    /// Writes `src` (its low `size` bytes) to `loc`: a 32-bit write
    /// zero-extends, 8 and 16-bit ones merge.
    fn put(&mut self, insn: &Insn, loc: Loc, size: u8, src: R) -> Result<(), Unsupported> {
        match loc {
            Loc::Reg(r) => match size {
                8 => self.mov(W::X64, gpr(r), src),
                4 => self.e(a64::mov_reg(W::W32, gpr(r), src)),
                2 => self.e(a64::bfi(W::X64, gpr(r), src, 0, 16)),
                _ => {
                    let (g, high) = Self::byte_reg(insn, r);
                    self.e(a64::bfi(W::X64, g, src, if high { 8 } else { 0 }, 8))
                }
            },
            Loc::Mem => self.e(a64::stlr(Size::of(size), src, T0)),
        }
    }

    fn mov(&mut self, w: W, d: R, s: R) -> Result<(), Unsupported> {
        if d != s || w == W::W32 { self.e(a64::mov_reg(w, d, s)) } else { Ok(()) }
    }

    /// The r/m operand: a register, or memory with its address in T0.
    fn rm(&mut self, insn: &Insn, next: u64) -> Result<Loc, Unsupported> {
        match insn.mem {
            None => Ok(Loc::Reg(insn.rm())),
            Some(m) => {
                self.ea(insn, &m, next, T0, true)?;
                Ok(Loc::Mem)
            }
        }
    }

    /// The effective address of `m` into `d` (with the GS base when
    /// `segment` and the instruction says GS; FS is the interpreter's).
    fn ea(
        &mut self,
        insn: &Insn,
        m: &Mem,
        next: u64,
        d: R,
        segment: bool,
    ) -> Result<(), Unsupported> {
        if segment && insn.seg == Seg::Fs {
            return Err(Unsupported);
        }
        let disp = i64::from(m.disp) as u64;
        if m.base == decode::RIP {
            let target = next.wrapping_add(disp);
            let target = if m.addr32 { target & 0xffff_ffff } else { target };
            self.a.mov_imm(d, target)?;
        } else {
            let mut have = false;
            if m.base != decode::NONE {
                self.mov(W::X64, d, gpr(m.base))?;
                have = true;
            }
            if m.index != decode::NONE {
                let idx = gpr(m.index);
                let shift = m.scale.trailing_zeros();
                if have {
                    self.e(a64::add_shifted(W::X64, d, d, idx, Shift::Lsl, shift))?;
                } else {
                    self.e(a64::lsl_imm(W::X64, d, idx, shift))?;
                    have = true;
                }
            }
            if !have {
                self.a.mov_imm(d, disp)?;
            } else if m.disp > 0 && m.disp < 4096 {
                self.e(a64::add_imm(W::X64, d, d, m.disp as u32))?;
            } else if m.disp < 0 && m.disp > -4096 {
                self.e(a64::sub_imm(W::X64, d, d, m.disp.unsigned_abs()))?;
            } else if m.disp != 0 {
                self.a.mov_imm(SCRATCH, disp)?;
                self.e(a64::add_reg(W::X64, d, d, SCRATCH))?;
            }
            if m.addr32 {
                self.e(a64::mov_reg(W::W32, d, d))?;
            }
        }
        if segment && insn.seg == Seg::Gs {
            self.e(a64::add_reg(W::X64, d, d, TEB))?;
        }
        Ok(())
    }

    /// `d` = the immediate `value` (an A64 register holding it).
    fn imm(&mut self, d: R, value: u64) -> Result<R, Unsupported> {
        if value == 0 {
            return Ok(XZR);
        }
        self.a.mov_imm(d, value)?;
        Ok(d)
    }

    // ---- exits ---------------------------------------------------------

    /// x16 = `rip`, C as x86's, then `svc #kind`. Chained, a direct
    /// exit (NEXT) starts with the NOP a link makes a branch (`Link`).
    fn exit_to(&mut self, rip: u64, kind: u16) -> Result<(), Unsupported> {
        self.normal()?;
        let patch = self.a.len();
        let link = self.opt.chain && kind == exit::NEXT;
        if link {
            self.e(a64::NOP)?;
        }
        self.a.mov_imm(RIP, rip)?;
        let svc = self.a.len();
        self.e(a64::svc(kind))?;
        if link && let Some(free) = self.links.iter_mut().find(|l| l.is_none()) {
            *free = Some(Link { patch: patch as u32, svc: svc as u32, target: rip });
        }
        Ok(())
    }

    /// An exit to the rip already in x16. Chained: through the table
    /// (`regs::table_slot`), whose slot holds a block's checked entry or
    /// the miss stub; neither the lookup nor the branch touches NZCV.
    fn exit_dynamic(&mut self) -> Result<Flow, Unsupported> {
        self.normal()?;
        if self.opt.chain {
            self.e(a64::eor_shifted(W::X64, SCRATCH, RIP, RIP, Shift::Lsr, 12))?;
            self.e(a64::ubfx(W::X64, SCRATCH, SCRATCH, 0, regs::TABLE_BITS))?;
            self.e(a64::add_shifted(W::X64, SCRATCH, TABLE, SCRATCH, Shift::Lsl, 3))?;
            self.e(a64::ldr(Size::D, SCRATCH, SCRATCH, 0))?;
            self.e(a64::br(SCRATCH))?;
        } else {
            self.e(a64::svc(exit::NEXT))?;
        }
        Ok(Flow::End)
    }

    /// An exception exit: x16 the rip it reports, x17 its vector.
    fn exception(&mut self, rip: u64, vector: u8) -> Result<Flow, Unsupported> {
        self.normal()?;
        self.e(a64::movz(W::X64, SCRATCH, u32::from(vector), 0))?;
        self.exit_to(rip, exit::EXC)?;
        Ok(Flow::End)
    }

    /// Jcc: a conditional branch to the taken exit, the fall-through's
    /// exit, then the taken one.
    fn jcc(&mut self, cc: u8, target: u64, next: u64) -> Tr {
        let taken_inv;
        match self.cond(cc)? {
            Some(c) => {
                // The branch, after any flip `cond` emitted.
                let branch = self.a.len();
                self.e(0)?;
                taken_inv = self.inv;
                self.exit_to(next, exit::NEXT)?;
                let to = self.a.len();
                self.a.patch(branch, a64::b_cond(c, (to - branch) as i32));
            }
            None => {
                self.cond_value(cc, T2)?;
                let at = self.a.len();
                self.e(0)?;
                taken_inv = self.inv;
                self.exit_to(next, exit::NEXT)?;
                let to = self.a.len();
                self.a.patch(at, a64::cbnz(W::X64, T2, (to - at) as i32));
            }
        }
        self.inv = taken_inv;
        self.exit_to(target, exit::NEXT)?;
        Ok(Flow::End)
    }

    /// Pushes `value` (8 bytes): the store first, then rsp.
    fn push(&mut self, value: R) -> Result<(), Unsupported> {
        self.e(a64::sub_imm(W::X64, T0, gpr(4), 8))?;
        self.e(a64::stlr(Size::D, value, T0))?;
        self.e(a64::mov_reg(W::X64, gpr(4), T0))
    }

    // ---- instructions --------------------------------------------------

    fn insn(&mut self, insn: &Insn, rip: u64, next: u64) -> Tr {
        if insn.pfx & decode::LOCK != 0 {
            return Err(Unsupported);
        }
        // F2/F3 change what some instructions are; only the ones they
        // do not change are taken (REP RET, PAUSE).
        if insn.rep != 0 && !(insn.map == Map::Primary && matches!(insn.op, 0xc3 | 0xc2 | 0x90)) {
            return Err(Unsupported);
        }
        // 66 on a near branch, a return, LEAVE: 16-bit forms (or what a
        // processor does with them): the interpreter's.
        let branch = match insn.map {
            Map::Primary => {
                matches!(insn.op, 0x70..=0x7f | 0xe8 | 0xe9 | 0xeb | 0xc2 | 0xc3 | 0xc9)
                    || insn.op == 0xff && matches!(insn.ext(), 2 | 4 | 6)
            }
            Map::M0F => (0x80..=0x8f).contains(&insn.op),
            _ => false,
        };
        if branch && insn.pfx & decode::OPSIZE != 0 {
            return Err(Unsupported);
        }
        match insn.map {
            Map::Primary => self.primary(insn, next),
            Map::M0F => self.map0f(insn, rip, next),
            _ => Err(Unsupported),
        }
    }

    fn primary(&mut self, insn: &Insn, next: u64) -> Tr {
        let op = insn.op;
        let size = insn.osize();
        match op {
            0x00..=0x3f if op & 7 < 6 => {
                let alu = Alu::from(op >> 3);
                let form = op & 7;
                let size = if form & 1 == 0 && form != 5 { 1 } else { size };
                match form {
                    0 | 1 => {
                        let dst = self.rm(insn, next)?;
                        self.alu_to(insn, alu, size, dst, Src::Reg(insn.reg()))
                    }
                    2 | 3 => {
                        let src = self.rm(insn, next)?;
                        self.alu_to(insn, alu, size, Loc::Reg(insn.reg()), Src::Loc(src))
                    }
                    4 => self.alu_to(insn, alu, 1, Loc::Reg(0), Src::Imm(insn.imm)),
                    _ => self.alu_to(insn, alu, size, Loc::Reg(0), Src::Imm(insn.imm)),
                }?;
                Ok(Flow::Next)
            }
            0x80 | 0x81 | 0x83 => {
                let size = if op == 0x80 { 1 } else { size };
                let dst = self.rm(insn, next)?;
                self.alu_to(insn, Alu::from(insn.ext()), size, dst, Src::Imm(insn.imm))?;
                Ok(Flow::Next)
            }
            0x84 | 0x85 => {
                let size = if op == 0x84 { 1 } else { size };
                let dst = self.rm(insn, next)?;
                self.test(insn, size, dst, Src::Reg(insn.reg()))?;
                Ok(Flow::Next)
            }
            0xa8 | 0xa9 => {
                let size = if op == 0xa8 { 1 } else { size };
                self.test(insn, size, Loc::Reg(0), Src::Imm(insn.imm))?;
                Ok(Flow::Next)
            }
            0x88..=0x8b => {
                let size = if op & 1 == 0 { 1 } else { size };
                let rm = self.rm(insn, next)?;
                let reg = Loc::Reg(insn.reg());
                let (from, to) = if op & 2 == 0 { (reg, rm) } else { (rm, reg) };
                let v = self.get(insn, from, size, T1)?;
                self.put(insn, to, size, v)?;
                Ok(Flow::Next)
            }
            0x8d => {
                let m = insn.mem.ok_or(Unsupported)?;
                self.ea(insn, &m, next, T0, false)?;
                self.put(insn, Loc::Reg(insn.reg()), size, T0)?;
                Ok(Flow::Next)
            }
            0x63 => {
                let src = self.rm(insn, next)?;
                let v = self.get(insn, src, 4, T1)?;
                if size == 8 {
                    self.e(a64::sxt(W::X64, gpr(insn.reg()), v, 32))?;
                } else {
                    self.put(insn, Loc::Reg(insn.reg()), size, v)?;
                }
                Ok(Flow::Next)
            }
            0x50..=0x57 if insn.osize64() == 8 => {
                self.push(gpr(insn.op_reg()))?;
                Ok(Flow::Next)
            }
            0x58..=0x5f if insn.osize64() == 8 => {
                self.e(a64::ldar(Size::D, T1, gpr(4)))?;
                self.e(a64::add_imm(W::X64, gpr(4), gpr(4), 8))?;
                self.e(a64::mov_reg(W::X64, gpr(insn.op_reg()), T1))?;
                Ok(Flow::Next)
            }
            0x68 | 0x6a if insn.osize64() == 8 => {
                let v = self.imm(T1, insn.imm)?;
                self.push(v)?;
                Ok(Flow::Next)
            }
            0x70..=0x7f => self.jcc(op & 15, next.wrapping_add(insn.imm), next),
            0x90 if insn.rex & 1 == 0 => Ok(Flow::Next),
            0x90..=0x97 => {
                let r = insn.op_reg();
                self.xchg(insn, size, Loc::Reg(r), 0)?;
                Ok(Flow::Next)
            }
            0x86 | 0x87 if insn.mem.is_none() => {
                // With memory it is locked: the interpreter's.
                let size = if op == 0x86 { 1 } else { size };
                self.xchg(insn, size, Loc::Reg(insn.rm()), insn.reg())?;
                Ok(Flow::Next)
            }
            0x98 => {
                match size {
                    8 => self.e(a64::sxt(W::X64, gpr(0), gpr(0), 32))?,
                    4 => self.e(a64::sxt(W::W32, gpr(0), gpr(0), 16))?,
                    _ => return Err(Unsupported),
                }
                Ok(Flow::Next)
            }
            0x99 => {
                match size {
                    8 => self.e(a64::asr_imm(W::X64, gpr(2), gpr(0), 63))?,
                    4 => self.e(a64::asr_imm(W::W32, gpr(2), gpr(0), 31))?,
                    _ => return Err(Unsupported),
                }
                Ok(Flow::Next)
            }
            0xb0..=0xb7 => {
                let v = self.imm(T1, insn.imm & 0xff)?;
                self.put(insn, Loc::Reg(insn.op_reg()), 1, v)?;
                Ok(Flow::Next)
            }
            0xb8..=0xbf => {
                let v = self.imm(T1, insn.imm & mask(size))?;
                self.put(insn, Loc::Reg(insn.op_reg()), size, v)?;
                Ok(Flow::Next)
            }
            0xc6 | 0xc7 if insn.ext() == 0 => {
                let size = if op == 0xc6 { 1 } else { size };
                let dst = self.rm(insn, next)?;
                let v = self.imm(T1, insn.imm & mask(size))?;
                self.put(insn, dst, size, v)?;
                Ok(Flow::Next)
            }
            0xc2 | 0xc3 => {
                self.e(a64::ldar(Size::D, T1, gpr(4)))?;
                let pop = 8 + if op == 0xc2 { insn.imm & 0xffff } else { 0 };
                if pop < 4096 {
                    self.e(a64::add_imm(W::X64, gpr(4), gpr(4), pop as u32))?;
                } else {
                    self.a.mov_imm(SCRATCH, pop)?;
                    self.e(a64::add_reg(W::X64, gpr(4), gpr(4), SCRATCH))?;
                }
                self.e(a64::mov_reg(W::X64, RIP, T1))?;
                self.exit_dynamic()
            }
            0xc9 => {
                // LEAVE: rsp = rbp, then pop rbp (the load first).
                self.e(a64::ldar(Size::D, T1, gpr(5)))?;
                self.e(a64::add_imm(W::X64, gpr(4), gpr(5), 8))?;
                self.e(a64::mov_reg(W::X64, gpr(5), T1))?;
                Ok(Flow::Next)
            }
            0xcc => self.exception(next, x64emu::cpu::BP),
            0xfc | 0xfd => {
                // CLD, STD: DF is in OTHER.
                let df = a64::logical_imm(W::X64, x64emu::flags::DF).ok_or(Unsupported)?;
                let keep = a64::logical_imm(W::X64, !x64emu::flags::DF).ok_or(Unsupported)?;
                self.e(if op == 0xfc {
                    a64::and_imm(W::X64, OTHER, OTHER, keep)
                } else {
                    a64::orr_imm(W::X64, OTHER, OTHER, df)
                })?;
                Ok(Flow::Next)
            }
            0xe8 => {
                self.a.mov_imm(T1, next)?;
                self.push(T1)?;
                self.exit_to(next.wrapping_add(insn.imm), exit::NEXT)?;
                Ok(Flow::End)
            }
            0xe9 | 0xeb => {
                self.exit_to(next.wrapping_add(insn.imm), exit::NEXT)?;
                Ok(Flow::End)
            }
            0xf6 | 0xf7 => {
                let size = if op == 0xf6 { 1 } else { size };
                let dst = self.rm(insn, next)?;
                match insn.ext() {
                    0 | 1 => self.test(insn, size, dst, Src::Imm(insn.imm))?,
                    2 => {
                        let v = self.get(insn, dst, size, T1)?;
                        self.e(a64::mvn(width(size), T2, v))?;
                        self.put(insn, dst, size, T2)?;
                    }
                    3 => {
                        let v = self.get(insn, dst, size, T1)?;
                        if let Loc::Mem = dst {
                            self.e(a64::sub_reg(width(size), T2, XZR, v))?;
                            self.put(insn, dst, size, T2)?;
                            self.arith(Alu::Sub, size, T2, XZR, v)?;
                        } else {
                            self.arith(Alu::Sub, size, T2, XZR, v)?;
                            self.put(insn, dst, size, T2)?;
                        }
                    }
                    _ => return Err(Unsupported),
                }
                Ok(Flow::Next)
            }
            0xfe | 0xff => {
                let size = if op == 0xfe { 1 } else { size };
                match insn.ext() {
                    0 | 1 => {
                        let dec = insn.ext() == 1;
                        let dst = self.rm(insn, next)?;
                        let v = self.get(insn, dst, size, T1)?;
                        if let Loc::Mem = dst {
                            let w = width(size);
                            self.e(if dec {
                                a64::sub_imm(w, T2, v, 1)
                            } else {
                                a64::add_imm(w, T2, v, 1)
                            })?;
                            self.put(insn, dst, size, T2)?;
                        }
                        self.incdec(dec, size, T2, v)?;
                        if let Loc::Reg(_) = dst {
                            self.put(insn, dst, size, T2)?;
                        }
                        Ok(Flow::Next)
                    }
                    2 if op == 0xff => {
                        // CALL r/m64: the target first (its load may
                        // fault), then the push.
                        let src = self.rm(insn, next)?;
                        let v = self.get(insn, src, 8, T1)?;
                        self.e(a64::mov_reg(W::X64, T2, v))?;
                        self.a.mov_imm(T1, next)?;
                        self.push(T1)?;
                        self.e(a64::mov_reg(W::X64, RIP, T2))?;
                        self.exit_dynamic()
                    }
                    4 if op == 0xff => {
                        let src = self.rm(insn, next)?;
                        let v = self.get(insn, src, 8, T1)?;
                        self.e(a64::mov_reg(W::X64, RIP, v))?;
                        self.exit_dynamic()
                    }
                    6 if op == 0xff && insn.osize64() == 8 => {
                        let src = self.rm(insn, next)?;
                        let v = self.get(insn, src, 8, T1)?;
                        self.e(a64::mov_reg(W::X64, T2, v))?;
                        self.push(T2)?;
                        Ok(Flow::Next)
                    }
                    _ => Err(Unsupported),
                }
            }
            _ => Err(Unsupported),
        }
    }

    fn map0f(&mut self, insn: &Insn, rip: u64, next: u64) -> Tr {
        let op = insn.op;
        let size = insn.osize();
        match op {
            0x05 => {
                self.exit_to(next, exit::SYSCALL)?;
                Ok(Flow::End)
            }
            0x0b => self.exception(rip, x64emu::cpu::UD),
            0x1f if insn.ext() == 0 => Ok(Flow::Next),
            0x40..=0x4f if size >= 4 => {
                let src = self.rm(insn, next)?;
                let v = self.get(insn, src, size, T1)?;
                let d = gpr(insn.reg());
                let w = width(size);
                match self.cond(op & 15)? {
                    Some(c) => self.e(a64::csel(w, d, v, d, c))?,
                    None => {
                        // P/NP: a mask from the parity, then a blend.
                        self.cond_value(op & 15, T2)?;
                        self.e(a64::sub_reg(W::X64, T2, XZR, T2))?;
                        self.e(a64::and_reg(W::X64, T3, v, T2))?;
                        self.e(a64::bic_reg(W::X64, T4, d, T2))?;
                        self.e(a64::orr_reg(w, d, T3, T4))?;
                    }
                }
                Ok(Flow::Next)
            }
            0x80..=0x8f => self.jcc(op & 15, next.wrapping_add(insn.imm), next),
            0x90..=0x9f => {
                let dst = self.rm(insn, next)?;
                self.cond_value(op & 15, T2)?;
                self.put(insn, dst, 1, T2)?;
                Ok(Flow::Next)
            }
            0xb6 | 0xb7 | 0xbe | 0xbf => {
                let from = if op & 1 == 0 { 1 } else { 2 };
                let src = self.rm(insn, next)?;
                let v = self.get(insn, src, from, T1)?;
                let bits = 8 * u32::from(from);
                if op >= 0xbe {
                    self.e(a64::sxt(W::X64, T2, v, bits))?;
                } else {
                    self.e(a64::ubfx(W::X64, T2, v, 0, bits))?;
                }
                self.put(insn, Loc::Reg(insn.reg()), size, T2)?;
                Ok(Flow::Next)
            }
            0xc8..=0xcf if size >= 4 => {
                let r = gpr(insn.op_reg());
                self.e(a64::rev(width(size), r, r))?;
                Ok(Flow::Next)
            }
            _ => Err(Unsupported),
        }
    }

    /// XCHG of register `b` (x86 number) with `a`.
    fn xchg(&mut self, insn: &Insn, size: u8, a: Loc, b: u8) -> Result<(), Unsupported> {
        let va = self.get(insn, a, size, T1)?;
        let vb = self.get(insn, Loc::Reg(b), size, T2)?;
        self.e(a64::mov_reg(W::X64, T3, va))?;
        self.e(a64::mov_reg(W::X64, T4, vb))?;
        self.put(insn, a, size, T4)?;
        self.put(insn, Loc::Reg(b), size, T3)
    }

    /// The second operand of an ALU operation.
    fn src(&mut self, insn: &Insn, src: Src, size: u8) -> Result<R, Unsupported> {
        match src {
            Src::Reg(r) => self.get(insn, Loc::Reg(r), size, T2),
            Src::Loc(l) => self.get(insn, l, size, T2),
            Src::Imm(v) => self.imm(T2, v & mask(size)),
        }
    }

    /// `dst` = `dst` op `src` (CMP: flags only).
    fn alu_to(
        &mut self,
        insn: &Insn,
        op: Alu,
        size: u8,
        dst: Loc,
        src: Src,
    ) -> Result<(), Unsupported> {
        // Loads first: a memory source, then the destination's value.
        let b = self.src(insn, src, size)?;
        let a = self.get(insn, dst, size, T1)?;
        match dst {
            Loc::Reg(r) => {
                // A 32 and 64-bit result straight into the register (a
                // 32-bit write zero-extends, as x86's).
                let d = if size >= 4 && op.writes() { gpr(r) } else { RESULT };
                self.arith(op, size, d, a, b)?;
                if op.writes() && d != gpr(r) {
                    self.put(insn, dst, size, d)?;
                }
            }
            Loc::Mem => {
                if !op.writes() {
                    return self.arith(op, size, RESULT, a, b);
                }
                if matches!(op, Alu::Adc | Alu::Sbb) {
                    // Their value needs C before the store.
                    return Err(Unsupported);
                }
                self.value(op, size, T4, a, b)?;
                self.put(insn, dst, size, T4)?;
                if op.logic() {
                    self.logic_flags(size, T4)?;
                } else {
                    self.arith(op, size, RESULT, a, b)?;
                }
            }
        }
        Ok(())
    }

    /// TEST: AND's flags, nothing written.
    fn test(&mut self, insn: &Insn, size: u8, dst: Loc, src: Src) -> Result<(), Unsupported> {
        let b = self.src(insn, src, size)?;
        let a = self.get(insn, dst, size, T1)?;
        self.arith(Alu::And, size, RESULT, a, b)
    }
}

/// Where a result goes that is not a register's (CMP's, a narrow one's
/// before its merge, one recomputed for the flags after a store): not an
/// operand's temporary (T1, T2) nor the narrow path's (T3, T4). T0's
/// address is used up by then.
const RESULT: R = T0;

/// An ALU instruction's second operand.
#[derive(Clone, Copy, Debug)]
enum Src {
    Reg(u8),
    Loc(Loc),
    Imm(u64),
}
