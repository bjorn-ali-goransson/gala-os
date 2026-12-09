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

use crate::a64::{
    self, Asm, AtomicOp, Cond, FArith, FCmp, Fp, Full, Narrow, Pair, R, Shift, Size, VArith,
    VLogic, VShift, W, XZR,
};
use crate::regs::{
    self, AF_SRC, BUDGET, OTHER, PF_SRC, RIP, SCRATCH, T0, T1, T2, T3, T4, TABLE, TEB, exit, gpr,
};

/// Where the translator reads the guest's code: up to 15 bytes at `rip`
/// the program may execute (fewer before a page it may not).
pub trait Code {
    fn fetch(&mut self, rip: u64, buf: &mut [u8; 15]) -> usize;

    /// Whether the instruction at `rip` took an alignment fault in
    /// translated code (an unaligned ordered access): its loads and
    /// stores are then plain LDR/STR with the barriers that keep x86's
    /// order (`Translator::load`, `Translator::store`). None by default.
    fn plain(&mut self, _rip: u64) -> bool {
        false
    }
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
    /// FEAT_LSE: LOCKed instructions and XCHG with memory as the atomic
    /// memory operations (else the interpreter's).
    pub lse: bool,
    /// How guest loads and stores are made (`Order`).
    pub order: Order,
    /// SSE's floating point on the processor's arithmetic (`regs::fp`;
    /// else the interpreter's): the kernel's probe found FPCR.FZ and
    /// FPSR behaving as the Arm ARM says.
    pub fp: bool,
    /// Flag liveness (`Live`): a flag no later instruction of the block
    /// reads before another sets it is not computed.
    pub liveness: bool,
    /// Chained, the return-address stack (`regs::RAS_BYTES`): a CALL
    /// pushes its return address with its exit there, a RET whose
    /// popped address is the entry's goes straight to that exit.
    pub ret_stack: bool,
    /// The block is 32-bit code (compatibility mode, a WOW64 thread's:
    /// `x64emu::Cpu::cs` 0x23): decoded as x86-32's (`decode_in`), every
    /// address wrapped at 4 GiB, a 4-byte stack slot on esp, FS's base
    /// in x15 (`regs::FS32`), r8-r15 left alone (32-bit code cannot
    /// name them). The kernel keys blocks by mode as well as rip.
    pub m32: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            flagm: true,
            max_insns: 64,
            chain: false,
            lse: true,
            order: Order::Rcsc,
            fp: true,
            liveness: true,
            ret_stack: true,
            m32: false,
        }
    }
}

/// How translated code keeps x86's memory ordering (total store order:
/// loads in order, stores in order, a store may pass a later load to
/// another address; ARCHITECTURE "The x64 JIT on ARM64", "Memory
/// ordering"). Never plain LDR/STR, not even for a process with one
/// thread: its loads are ordered against writers outside it too (the
/// kernel's time in KUSER_SHARED_DATA, read high, low, high again while
/// another processor updates it; memory shared with another process).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// LDAPR/STLR (FEAT_LRCPC): TSO exactly, the store-to-load
    /// reordering included.
    Rcpc,
    /// LDAR/STLR: stronger than TSO (a load waits for earlier stores).
    Rcsc,
}

/// A direct exit of a chained block: the word at `patch` is `unlinked`
/// (a NOP, or a CALL's B to its exit) until the kernel makes it a `B` to
/// the entry of the block at `target` (`BL` for a CALL's: x30 and the
/// processor's return prediction then hold its return's exit); `svc` is
/// the exit's own `svc NEXT` (the word an unlinked exit stops at).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub patch: u32,
    pub svc: u32,
    pub target: u64,
    pub unlinked: u32,
    pub call: bool,
}

impl Link {
    /// The word at `patch` while it is linked to the entry `words` away.
    pub const fn linked(&self, words: i32) -> u32 {
        if self.call { a64::bl(words) } else { a64::b(words) }
    }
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
/// 32-bit code's last address: every address wraps here (`Options::m32`).
const LAST32: u64 = 0xffff_ffff;

/// An instruction the translator leaves to the interpreter.
#[derive(Clone, Copy, Debug)]
struct Unsupported;

impl From<Full> for Unsupported {
    fn from(_: Full) -> Self {
        Unsupported
    }
}

type Tr = Result<Flow, Unsupported>;
type Tr0 = Result<(), Unsupported>;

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
    /// The flags of the instruction being translated that nothing reads
    /// (`live`'s classes): not computed.
    dead: u8,
    /// The instruction being translated has plain accesses (`Code::plain`).
    plain: bool,
}

/// Flag liveness over a block (ROADMAP XT step 2's step 14). The flags
/// fall into classes an instruction sets whole: CF, OF, SF and ZF
/// together, PF, AF. A class an instruction sets is dead when a later
/// instruction of the same block sets it again before any reads it, and
/// then it is not computed (no PF/AF source moved, ADD for ADDS, no
/// test of a logical result).
///
/// Everything that can see the flags reads them all: an exit (the
/// block's end, a branch, the interpreter's instruction), and any
/// instruction that may stop in the middle of the block, since a fault
/// or a floating-point fallback is mapped back to the state before it
/// (a memory operand, SSE, LOCK, anything not in `effect`'s list). So
/// the flags are exact wherever the block can stop.
mod live {
    pub const CF: u8 = 1;
    pub const OF: u8 = 2;
    pub const SZ: u8 = 4;
    pub const PF: u8 = 8;
    pub const AF: u8 = 16;
    /// N, Z, C and V together.
    pub const NZCV: u8 = CF | OF | SZ;
    pub const ALL: u8 = NZCV | PF | AF;
}

/// The longest block the liveness pass looks at (`Options::max_insns`
/// beyond it: later instructions compute every flag).
const LIVE_INSNS: usize = 64;

/// The flag classes an instruction reads and sets (`live`); reads
/// `ALL` for anything that is not a register-only form known here.
fn effect(insn: &Insn) -> (u8, u8) {
    use live::{ALL, CF};
    const NONE: (u8, u8) = (0, 0);
    if insn.pfx & decode::LOCK != 0 || insn.rep != 0 || insn.seg != Seg::None {
        return (ALL, 0);
    }
    // 63 is ARPL in 32-bit code (it writes ZF; the interpreter's).
    if insn.m32 && insn.map == Map::Primary && insn.op == 0x63 {
        return (ALL, 0);
    }
    let lea = insn.map == Map::Primary && insn.op == 0x8d;
    if insn.mem.is_some() && !lea {
        return (ALL, 0);
    }
    let alu = |n: u8| if matches!(n & 7, 2 | 3) { (CF, ALL) } else { (0, ALL) };
    match (insn.map, insn.op) {
        (Map::Primary, op @ 0x00..=0x3f) if op & 7 < 6 => alu(op >> 3),
        (Map::Primary, 0x80 | 0x81 | 0x83) => alu(insn.ext()),
        (Map::Primary, 0x84 | 0x85 | 0xa8 | 0xa9) => (0, ALL),
        (Map::Primary, 0xfe | 0xff) if insn.ext() < 2 => (0, ALL & !CF),
        (Map::Primary, 0x88..=0x8b | 0x8d | 0x63 | 0x90 | 0x98 | 0x99 | 0xb0..=0xbf) => NONE,
        (Map::Primary, 0x86 | 0x87) => NONE,
        (Map::Primary, 0xc6 | 0xc7) if insn.ext() == 0 => NONE,
        (Map::M0F, 0xb6 | 0xb7 | 0xbe | 0xbf | 0xc8..=0xcf) => NONE,
        _ => (ALL, 0),
    }
}

/// The dead flags of each of the first instructions of the block at
/// `rip` (as `translate` would decode them, at most `limit`), and how
/// many were looked at: past them, every flag is taken as read.
fn liveness(
    code: &mut impl Code,
    rip: u64,
    opt: &Options,
    limit: usize,
) -> ([u8; LIVE_INSNS], usize) {
    let mut fx = [(live::ALL, 0u8); LIVE_INSNS];
    let mut n = 0;
    let mut at = rip;
    let limit = limit.min(LIVE_INSNS).min(opt.max_insns as usize);
    while n < limit && (n == 0 || (at ^ rip) >> 12 == 0) {
        let mut bytes = [0u8; 15];
        let len = code.fetch(at, &mut bytes);
        let Ok(insn) = decode::decode_in(&bytes[..len], opt.m32) else { break };
        fx[n] = effect(&insn);
        n += 1;
        at += u64::from(insn.len);
        if fx[n - 1].0 == live::ALL {
            // Everything before it is live there; nothing after it
            // changes that.
            break;
        }
    }
    let mut dead = [0u8; LIVE_INSNS];
    let mut after = live::ALL;
    for k in (0..n).rev() {
        let (reads, writes) = fx[k];
        dead[k] = writes & !after;
        after = reads | (after & !writes);
    }
    (dead, n)
}

/// Translates the block at `rip` into `out`, its points into `points`.
pub fn translate(
    code: &mut impl Code,
    rip: u64,
    out: &mut [u32],
    points: &mut [Point],
    opt: Options,
) -> Result<Block, Refused> {
    let mut limit = if opt.liveness { LIVE_INSNS } else { 0 };
    loop {
        let (dead, looked) = liveness(code, rip, &opt, limit);
        match translate_with(code, rip, out, points, opt, &dead[..looked]) {
            // It ended before an instruction the pass took as run, with
            // flags dropped for it: again, the pass told where it ends.
            Err(Retry(n)) => limit = n,
            Ok(r) => return r,
        }
    }
}

/// `translate_with` ended the block after `n` instructions where the
/// liveness pass went on.
struct Retry(usize);

fn translate_with(
    code: &mut impl Code,
    rip: u64,
    out: &mut [u32],
    points: &mut [Point],
    opt: Options,
    dead: &[u8],
) -> Result<Result<Block, Refused>, Retry> {
    let mut t = Translator {
        a: Asm::new(out),
        inv: false,
        opt,
        check: 0,
        entry: 0,
        links: [None; 2],
        dead: 0,
        plain: false,
    };
    // A block that ends after `n` instructions is right if the pass
    // looked at no more than those, or dropped nothing before them.
    let ends = |n: u32| -> Result<(), Retry> {
        let n = n as usize;
        if n < dead.len() && dead[..n].iter().any(|&d| d != 0) {
            return Err(Retry(n));
        }
        Ok(())
    };
    let reserve = if opt.chain { CHAIN_WORDS } else { 0 };
    if opt.chain && t.chain_entry(rip).is_err() {
        return Ok(Err(Refused::NoRoom));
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
            ends(insns)?;
            if t.exit_to(at, exit::NEXT).is_err() {
                return Ok(Err(Refused::NoRoom));
            }
            return Ok(t.block(rip, insns, at - rip, None));
        }
        if !room {
            return Ok(Err(Refused::NoRoom));
        }
        // 32-bit code whose bytes may run past 4 GiB (where they wrap to
        // address 0) is the interpreter's, as code that cannot be
        // fetched is.
        let wraps = opt.m32 && at > LAST32 - (decode::MAX_LEN as u64 - 1);
        let insn = match (wraps, decode::decode_in(&bytes[..n], opt.m32)) {
            (false, Ok(i)) => i,
            (false, Err(decode::DecodeError::Truncated(k))) if k >= n && n < 15 => {
                // The rest is on a page the program may not execute: the
                // interpreter raises its fault.
                if first {
                    return Ok(Err(Refused::Fetch));
                }
                ends(insns)?;
                if t.exit_to(at, exit::INTERP).is_err() {
                    return Ok(Err(Refused::NoRoom));
                }
                return Ok(t.block(rip, insns, at - rip, None));
            }
            (true, _) => {
                if first {
                    return Ok(Err(Refused::Fetch));
                }
                ends(insns)?;
                if t.exit_to(at, exit::INTERP).is_err() {
                    return Ok(Err(Refused::NoRoom));
                }
                return Ok(t.block(rip, insns, at - rip, None));
            }
            (false, Err(_)) => {
                let stop = Stop { bytes, len: 0 };
                if first {
                    return Ok(Err(Refused::Interpret(stop)));
                }
                ends(insns)?;
                if t.exit_to(at, exit::INTERP).is_err() {
                    return Ok(Err(Refused::NoRoom));
                }
                return Ok(t.block(rip, insns, at - rip, Some(stop)));
            }
        };
        let next = at + u64::from(insn.len);
        let (start, inv) = (t.a.len(), t.inv);
        points[insns as usize] =
            Point { host: start as u32, guest: (at - rip) as u32, inverted: inv };
        t.dead = dead.get(insns as usize).copied().unwrap_or(0);
        t.plain = code.plain(at);
        match t.insn(&insn, at, next) {
            Ok(Flow::Next) => {
                insns += 1;
                at = next;
            }
            Ok(Flow::End) => {
                ends(insns + 1)?;
                return Ok(t.block(rip, insns + 1, next - rip, None));
            }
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
                    return Ok(Err(Refused::Interpret(stop)));
                }
                ends(insns)?;
                if t.exit_to(at, exit::INTERP).is_err() {
                    return Ok(Err(Refused::NoRoom));
                }
                return Ok(t.block(rip, insns, at - rip, Some(stop)));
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
        let dead = self.dead;
        if !op.logic() && dead & live::AF == 0 {
            self.e(a64::eor_reg(W::X64, AF_SRC, a, b))?;
        }
        if dead & live::NZCV == live::NZCV && size >= 4 && !matches!(op, Alu::Adc | Alu::Sbb) {
            // N, Z, C and V are set again before anything reads them:
            // the value alone (C's polarity stays as it was).
            self.value(op, size, d, a, b)?;
            return self.sources(op, d);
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
        } else if matches!(op, Alu::Adc | Alu::Sbb) {
            // The operands at the top of a W register, the bits below
            // one's all ones for ADC (a carry in at bit 0 reaches the
            // top through them) and zeros for SBB (a borrow does): N, C
            // and V come out as the narrow operation's, Z then from the
            // narrow result, as the bits below may not be zero.
            let sh = 32 - 8 * u32::from(size);
            self.e(a64::lsl_imm(W::W32, T3, a, sh))?;
            self.e(a64::lsl_imm(W::W32, T4, b, sh))?;
            if matches!(op, Alu::Adc) {
                let low = a64::logical_imm(W::W32, (1 << sh) - 1).ok_or(Unsupported)?;
                self.e(a64::orr_imm(W::W32, T3, T3, low))?;
                self.e(a64::adcs(W::W32, T3, T3, T4))?;
            } else {
                self.e(a64::sbcs(W::W32, T3, T3, T4))?;
            }
            self.e(a64::lsr_imm(W::W32, d, T3, sh))?;
            self.e(a64::mrs_nzcv(T3))?;
            self.e(a64::subs_imm(W::W32, XZR, d, 0))?;
            self.e(a64::cset(W::W32, T4, Cond::Eq))?;
            self.e(a64::bfi(W::X64, T3, T4, 30, 1))?;
            self.e(a64::msr_nzcv(T3))?;
        } else {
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
        self.inv = matches!(op, Alu::Sub | Alu::Cmp | Alu::Sbb);
        self.sources(op, d)
    }

    /// PF's source (the result `d`) and, for a logical operation, AF's
    /// (the same: AF 0), unless dead.
    fn sources(&mut self, op: Alu, d: R) -> Result<(), Unsupported> {
        if self.dead & live::PF == 0 {
            self.e(a64::mov_reg(W::X64, PF_SRC, d))?;
        }
        if op.logic() && self.dead & live::AF == 0 {
            self.e(a64::mov_reg(W::X64, AF_SRC, d))?;
        }
        Ok(())
    }

    /// The flags of a logical result in `res` (`size` bytes): N and Z
    /// from it, C = V = 0, AF 0.
    fn logic_flags(&mut self, size: u8, res: R) -> Result<(), Unsupported> {
        if self.dead & live::NZCV != live::NZCV {
            if size >= 4 {
                self.e(a64::ands_reg(width(size), XZR, res, res))?;
            } else {
                let sh = 32 - 8 * u32::from(size);
                self.e(a64::lsl_imm(W::W32, T3, res, sh))?;
                self.e(a64::ands_reg(W::W32, XZR, T3, T3))?;
            }
            self.inv = false;
        }
        self.sources(Alu::And, res)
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
        let one = a64::logical_imm(W::X64, 1).ok_or(Unsupported)?;
        if self.dead & live::AF == 0 {
            self.e(a64::eor_imm(W::X64, AF_SRC, a, one))?;
        }
        if self.dead & (live::OF | live::SZ) == live::OF | live::SZ && size >= 4 {
            // OF, SF and ZF set again before anything reads them: NZCV
            // is left alone (CF is kept as it must be).
            let w = width(size);
            self.e(if dec { a64::sub_imm(w, d, a, 1) } else { a64::add_imm(w, d, a, 1) })?;
            return self.sources(Alu::Add, d);
        }
        self.e(a64::mrs_nzcv(SCRATCH))?;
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
        self.sources(Alu::Add, d)?;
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
                self.load(size, tmp, T0)?;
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
            Loc::Mem => self.store(size, src, T0),
        }
    }

    /// A guest load of `size` bytes at `[n]` into `t`, zero-extended, as
    /// `Options::order` says; in an instruction with plain accesses
    /// (`Code::plain`: it took an alignment fault, which an ordered
    /// access takes when unaligned without FEAT_LSE2, or across 16 bytes
    /// with it) LDR then DMB ISHLD, which orders it before every later
    /// access as an acquire does (and, in 32-bit code, the test of an
    /// access running past 4 GiB that plain accesses need).
    fn load(&mut self, size: u8, t: R, n: R) -> Result<(), Unsupported> {
        if self.plain {
            self.wrap_falls_back(n, u32::from(size))?;
            self.e(a64::ldr(Size::of(size), t, n, 0))?;
            return self.e(a64::DMB_ISHLD);
        }
        let size = Size::of(size);
        self.e(match self.opt.order {
            Order::Rcpc => a64::ldapr(size, t, n),
            Order::Rcsc => a64::ldar(size, t, n),
        })
    }

    /// A guest store of the low `size` bytes of `t` at `[n]`: STLR
    /// whatever the order (x86 keeps stores in order, and after the
    /// loads before them); in an instruction with plain accesses DMB ISH
    /// then STR, which orders every earlier access before it as a
    /// release does (`load`).
    fn store(&mut self, size: u8, t: R, n: R) -> Result<(), Unsupported> {
        if self.plain {
            self.wrap_falls_back(n, u32::from(size))?;
            self.e(a64::DMB_ISH)?;
            return self.e(a64::str(Size::of(size), t, n, 0));
        }
        self.e(a64::stlr(Size::of(size), t, n))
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
        // 16-bit addressing (67 in 32-bit code), and a segment the mode
        // has no base register for: the interpreter's.
        if m.addr16 || segment && !self.has_segment(insn) {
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
        if segment {
            self.segment(insn, d)?;
        }
        Ok(())
    }

    /// Whether the translation has the base of `insn`'s segment: GS's
    /// (the TEB) in 64-bit code, FS's (the TEB32, `regs::FS32`) in
    /// 32-bit code; the other segments' bases are 0.
    fn has_segment(&self, insn: &Insn) -> bool {
        match insn.seg {
            Seg::None => true,
            Seg::Gs => !self.opt.m32,
            Seg::Fs => self.opt.m32,
        }
    }

    /// The segment's base added to the offset in `d` (32-bit code's
    /// linear address wraps at 4 GiB).
    fn segment(&mut self, insn: &Insn, d: R) -> Tr0 {
        if !self.has_segment(insn) {
            return Err(Unsupported);
        }
        match insn.seg {
            Seg::None => Ok(()),
            Seg::Gs => self.e(a64::add_reg(W::X64, d, d, TEB)),
            Seg::Fs => {
                self.e(a64::add_reg(W::W32, d, d, regs::FS32))?;
                Ok(())
            }
        }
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
        if link {
            let l = Link {
                patch: patch as u32,
                svc: svc as u32,
                target: rip,
                unlinked: a64::NOP,
                call: false,
            };
            self.add_link(l);
        }
        Ok(())
    }

    fn add_link(&mut self, l: Link) {
        if let Some(free) = self.links.iter_mut().find(|l| l.is_none()) {
            *free = Some(l);
        }
    }

    /// Whether CALL and RET use the return-address stack.
    fn ras(&self) -> bool {
        self.opt.chain && self.opt.ret_stack
    }

    /// A CALL's push on the return-address stack (`regs::RAS_BYTES`):
    /// SP down an entry (wrapping), then `ret` and the host address of the
    /// return's exit, whose ADR (the returned word) `call_exits` patches.
    /// Before the guest's own push: a fault there leaves no guest state
    /// changed (the stack is the kernel's, emptied at each entry).
    fn ras_push(&mut self, ret: u64) -> Result<usize, Unsupported> {
        self.e(a64::sub_imm(W::X64, SCRATCH, a64::SP, 16))?;
        let wrap = a64::logical_imm(W::X64, regs::RAS_WRAP).ok_or(Unsupported)?;
        self.e(a64::orr_imm(W::X64, a64::SP, SCRATCH, wrap))?;
        self.a.mov_imm(SCRATCH, ret)?;
        let adr = self.a.len();
        self.e(0)?;
        self.e(a64::stp(Pair::Offset, SCRATCH, T3, a64::SP, 0))?;
        Ok(adr)
    }

    /// A CALL's exits with the return-address stack: the transfer (a B
    /// to the exit to `target` that the kernel makes a BL to its block,
    /// or the table's lookup and a BLR), then the return's exit, at the
    /// address `ras_push` pushed (and the BL's return address), linked
    /// like any; then the exit to `target`.
    fn call_exits(&mut self, target: Option<u64>, ret: u64, adr: usize) -> Tr {
        self.normal()?;
        let transfer = self.a.len();
        match target {
            Some(_) => self.e(0)?,
            None => self.lookup(true)?,
        }
        let here = self.a.len();
        self.a.patch(adr, a64::adr(T3, (here - adr) as i32));
        self.exit_to(ret, exit::NEXT)?;
        if let Some(target) = target {
            let exit = self.a.len();
            let unlinked = a64::b((exit - transfer) as i32);
            self.a.patch(transfer, unlinked);
            self.a.mov_imm(RIP, target)?;
            let svc = self.a.len();
            self.e(a64::svc(exit::NEXT))?;
            let (patch, svc) = (transfer as u32, svc as u32);
            self.add_link(Link { patch, svc, target, unlinked, call: true });
        }
        Ok(Flow::End)
    }

    /// The indirect exit's lookup of x16's rip in the table
    /// (`regs::table_slot`), whose slot holds a block's checked entry or
    /// the miss stub, then a BR to it (a BLR for a CALL's); neither
    /// touches NZCV.
    fn lookup(&mut self, call: bool) -> Result<(), Unsupported> {
        self.e(a64::eor_shifted(W::X64, SCRATCH, RIP, RIP, Shift::Lsr, 12))?;
        self.e(a64::ubfx(W::X64, SCRATCH, SCRATCH, 0, regs::TABLE_BITS))?;
        self.e(a64::add_shifted(W::X64, SCRATCH, TABLE, SCRATCH, Shift::Lsl, 3))?;
        self.e(a64::ldr(Size::D, SCRATCH, SCRATCH, 0))?;
        self.e(if call { a64::blr(SCRATCH) } else { a64::br(SCRATCH) })
    }

    /// An exit to the rip already in x16. Chained: through the table
    /// (`lookup`). A RET's (`ret`) first pops the return-address stack:
    /// when it is not empty and its entry's guest address is x16, a RET
    /// to the entry's exit (the processor predicts it from the CALL's
    /// BL), else the lookup.
    fn exit_dynamic(&mut self, ret: bool) -> Result<Flow, Unsupported> {
        self.normal()?;
        if self.opt.chain {
            if ret && self.ras() {
                self.e(a64::add_imm(W::X64, SCRATCH, a64::SP, 0))?;
                let empty = self.a.len();
                self.e(0)?;
                self.e(a64::ldp(Pair::Post, SCRATCH, T0, a64::SP, 16))?;
                self.e(a64::eor_reg(W::X64, SCRATCH, SCRATCH, RIP))?;
                let differs = self.a.len();
                self.e(0)?;
                self.e(a64::ret(T0))?;
                let lookup = self.a.len();
                let bit = regs::RAS_EMPTY_BIT;
                self.a.patch(empty, a64::tbz(SCRATCH, bit, (lookup - empty) as i32));
                self.a.patch(differs, a64::cbnz(W::X64, SCRATCH, (lookup - differs) as i32));
            }
            self.lookup(false)?;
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

    /// Pushes `value` (a stack slot's bytes: `slot`): the store first,
    /// then rsp (esp in 32-bit code: 32 bits, wrapping, zero-extended).
    fn push(&mut self, value: R) -> Result<(), Unsupported> {
        let n = self.slot();
        self.e(a64::sub_imm(width(n), T0, gpr(4), u32::from(n)))?;
        self.store(n, value, T0)?;
        self.e(a64::mov_reg(W::X64, gpr(4), T0))
    }

    /// A stack slot's bytes: 8, or 4 in 32-bit code.
    fn slot(&self) -> u8 {
        if self.opt.m32 { 4 } else { 8 }
    }

    /// A register holding the top of the stack's address: rsp, or esp
    /// zero-extended into `d` in 32-bit code (the register's upper half
    /// is no part of the address there).
    fn sp_addr(&mut self, d: R) -> Result<R, Unsupported> {
        if self.opt.m32 {
            self.e(a64::mov_reg(W::W32, d, gpr(4)))?;
            Ok(d)
        } else {
            Ok(gpr(4))
        }
    }

    /// rsp moved up by `bytes` (esp: wrapping at 4 GiB in 32-bit code).
    fn sp_up(&mut self, bytes: u64) -> Tr0 {
        let w = width(self.slot());
        if bytes < 4096 {
            self.e(a64::add_imm(w, gpr(4), gpr(4), bytes as u32))
        } else {
            self.a.mov_imm(SCRATCH, bytes)?;
            self.e(a64::add_reg(w, gpr(4), gpr(4), SCRATCH))
        }
    }

    /// A branch target: 32-bit code's wraps at 4 GiB.
    fn target(&self, t: u64) -> u64 {
        if self.opt.m32 { t & LAST32 } else { t }
    }

    // ---- instructions --------------------------------------------------

    fn insn(&mut self, insn: &Insn, rip: u64, next: u64) -> Tr {
        if insn.pfx & decode::LOCK != 0 {
            if insn.rep != 0 {
                return Err(Unsupported);
            }
            self.locked(insn, next)?;
            return Ok(Flow::Next);
        }
        if insn.map == Map::M0F && is_sse(insn.op) {
            self.sse(insn, next)?;
            return Ok(Flow::Next);
        }
        // F2/F3 change what some instructions are; only the ones they
        // do not change are taken (REP RET, PAUSE).
        let ignores_rep = match insn.map {
            // REP RET, PAUSE; MOVS and STOS take it (`string`), SCAS
            // as REPNE or REPE (`scas`).
            Map::Primary => {
                matches!(insn.op, 0xc3 | 0xc2 | 0x90 | 0xa4 | 0xa5 | 0xaa | 0xab | 0xae | 0xaf)
            }
            // The hint space (ENDBR64 is F3 0F 1E FA); TZCNT and LZCNT,
            // which the profile does not have, are BSF and BSR.
            Map::M0F => matches!(insn.op, 0x0d | 0x18..=0x1f | 0xbc | 0xbd) && insn.rep == 0xf3,
            _ => false,
        };
        if insn.rep != 0 && !ignores_rep {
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
            Map::Primary => self.primary(insn, rip, next),
            Map::M0F => self.map0f(insn, rip, next),
            _ => Err(Unsupported),
        }
    }

    fn primary(&mut self, insn: &Insn, rip: u64, next: u64) -> Tr {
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
            // 82 is 80's alias in 32-bit code (and no instruction in
            // 64-bit code: the decoder refuses it there).
            0x80..=0x83 => {
                let size = if op & 1 == 0 { 1 } else { size };
                let dst = self.rm(insn, next)?;
                self.alu_to(insn, Alu::from(insn.ext()), size, dst, Src::Imm(insn.imm))?;
                Ok(Flow::Next)
            }
            // INC/DEC r16/r32: 32-bit code's (64-bit code's REX).
            0x40..=0x4f if self.opt.m32 => {
                let dst = Loc::Reg(op & 7);
                let v = self.get(insn, dst, size, T1)?;
                self.incdec(op >= 0x48, size, T2, v)?;
                self.put(insn, dst, size, T2)?;
                Ok(Flow::Next)
            }
            // MOV AL/eAX, moffs and back.
            0xa0..=0xa3 => {
                let size = if op & 1 == 0 { 1 } else { size };
                self.a.mov_imm(T0, insn.imm)?;
                self.segment(insn, T0)?;
                let (from, to) =
                    if op < 0xa2 { (Loc::Mem, Loc::Reg(0)) } else { (Loc::Reg(0), Loc::Mem) };
                let v = self.get(insn, from, size, T1)?;
                self.put(insn, to, size, v)?;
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
            // ARPL in 32-bit code: the interpreter's.
            0x63 if self.opt.m32 => Err(Unsupported),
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
            0x50..=0x57 if insn.osize64() == self.slot() => {
                self.push(gpr(insn.op_reg()))?;
                Ok(Flow::Next)
            }
            0x58..=0x5f if insn.osize64() == self.slot() => {
                let n = self.slot();
                let at = self.sp_addr(T0)?;
                self.load(n, T1, at)?;
                self.sp_up(u64::from(n))?;
                self.e(a64::mov_reg(width(n), gpr(insn.op_reg()), T1))?;
                Ok(Flow::Next)
            }
            // POP to memory (8F /0): the stack's value loaded, the
            // destination's address computed as after the pop (one based
            // on rsp, which would see it moved, is the interpreter's),
            // stored, then rsp moved.
            0x8f if insn.ext() == 0
                && insn.osize64() == self.slot()
                && insn.mem.is_some_and(|m| m.base != 4 && m.index != 4) =>
            {
                let n = self.slot();
                let at = self.sp_addr(T1)?;
                self.load(n, T1, at)?;
                let dst = self.rm(insn, next)?;
                self.put(insn, dst, n, T1)?;
                self.sp_up(u64::from(n))?;
                Ok(Flow::Next)
            }
            0x68 | 0x6a if insn.osize64() == self.slot() => {
                let v = self.imm(T1, insn.imm)?;
                self.push(v)?;
                Ok(Flow::Next)
            }
            0x69 | 0x6b => {
                let src = self.rm(insn, next)?;
                self.imul(insn, size, src, Some(insn.imm))?;
                Ok(Flow::Next)
            }
            0xc0 | 0xc1 | 0xd0..=0xd3 => {
                let size = if op & 1 == 0 { 1 } else { size };
                let count = match op {
                    0xc0 | 0xc1 => Some(insn.imm as u8),
                    0xd0 | 0xd1 => Some(1),
                    _ => None,
                };
                let dst = self.rm(insn, next)?;
                self.shift(insn, size, dst, count)?;
                Ok(Flow::Next)
            }
            0x70..=0x7f => self.jcc(op & 15, self.target(next.wrapping_add(insn.imm)), next),
            0x90 if insn.rex & 1 == 0 => Ok(Flow::Next),
            0x90..=0x97 => {
                let r = insn.op_reg();
                self.xchg(insn, size, Loc::Reg(r), 0)?;
                Ok(Flow::Next)
            }
            0x86 | 0x87 if insn.mem.is_none() => {
                let size = if op == 0x86 { 1 } else { size };
                self.xchg(insn, size, Loc::Reg(insn.rm()), insn.reg())?;
                Ok(Flow::Next)
            }
            // With memory it is locked, prefix or not.
            0x86 | 0x87 => {
                self.locked(insn, next)?;
                Ok(Flow::Next)
            }
            0x9c if insn.osize64() == self.slot() => {
                self.pushf()?;
                Ok(Flow::Next)
            }
            0x9d if insn.osize64() == self.slot() => self.popf(next),
            0xa4 | 0xa5 | 0xaa | 0xab => self.string(insn, rip, next),
            0xae | 0xaf => self.scas(insn, rip, next),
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
                let n = self.slot();
                let at = self.sp_addr(T0)?;
                self.load(n, T1, at)?;
                self.sp_up(u64::from(n) + if op == 0xc2 { insn.imm & 0xffff } else { 0 })?;
                self.e(a64::mov_reg(W::X64, RIP, T1))?;
                self.exit_dynamic(true)
            }
            0xc9 => {
                // LEAVE: rsp = rbp, then pop rbp (the load first); ebp
                // and esp in 32-bit code.
                let n = self.slot();
                let at = if self.opt.m32 {
                    self.e(a64::mov_reg(W::W32, T0, gpr(5)))?;
                    T0
                } else {
                    gpr(5)
                };
                self.load(n, T1, at)?;
                self.e(a64::add_imm(width(n), gpr(4), gpr(5), u32::from(n)))?;
                self.e(a64::mov_reg(width(n), gpr(5), T1))?;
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
                let target = self.target(next.wrapping_add(insn.imm));
                let adr = if self.ras() { Some(self.ras_push(next)?) } else { None };
                self.a.mov_imm(T1, next)?;
                self.push(T1)?;
                match adr {
                    Some(adr) => self.call_exits(Some(target), next, adr),
                    None => {
                        self.exit_to(target, exit::NEXT)?;
                        Ok(Flow::End)
                    }
                }
            }
            0xe9 | 0xeb => {
                self.exit_to(self.target(next.wrapping_add(insn.imm)), exit::NEXT)?;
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
                    4 | 5 => self.mul_wide(insn, size, dst, insn.ext() == 5)?,
                    _ => self.div(insn, size, dst, insn.ext() == 7)?,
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
                        // CALL r/m64 (r/m32 in 32-bit code): the target
                        // first (its load may fault), then the push.
                        let n = self.slot();
                        let src = self.rm(insn, next)?;
                        let v = self.get(insn, src, n, T1)?;
                        self.e(a64::mov_reg(width(n), T2, v))?;
                        let adr = if self.ras() { Some(self.ras_push(next)?) } else { None };
                        self.a.mov_imm(T1, next)?;
                        self.push(T1)?;
                        self.e(a64::mov_reg(W::X64, RIP, T2))?;
                        match adr {
                            Some(adr) => self.call_exits(None, next, adr),
                            None => self.exit_dynamic(false),
                        }
                    }
                    4 if op == 0xff => {
                        let n = self.slot();
                        let src = self.rm(insn, next)?;
                        let v = self.get(insn, src, n, T1)?;
                        self.e(a64::mov_reg(width(n), RIP, v))?;
                        self.exit_dynamic(false)
                    }
                    6 if op == 0xff && insn.osize64() == self.slot() => {
                        let n = self.slot();
                        let src = self.rm(insn, next)?;
                        let v = self.get(insn, src, n, T1)?;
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
            // SYSCALL: #UD in 32-bit code (the interpreter's).
            0x05 if !self.opt.m32 => {
                self.exit_to(next, exit::SYSCALL)?;
                Ok(Flow::End)
            }
            0x0b => self.exception(rip, x64emu::cpu::UD),
            // PREFETCH*, NOP r/m and the rest of the hint space: no
            // access, no fault.
            0x0d if insn.mem.is_some() => Ok(Flow::Next),
            0x18..=0x1f => Ok(Flow::Next),
            // LFENCE, MFENCE, SFENCE: x86's ordering of loads, of
            // everything, of stores, as barriers of the inner shareable
            // domain (every processor the program's threads run on).
            0xae if insn.mem.is_none() && (5..=7).contains(&insn.ext()) => {
                if insn.pfx & decode::OPSIZE != 0 {
                    return Err(Unsupported);
                }
                self.e([a64::DMB_ISHLD, a64::DMB_ISH, a64::DMB_ISHST][usize::from(insn.ext() - 5)])?;
                Ok(Flow::Next)
            }
            // LDMXCSR, STMXCSR (MXCSR in x29: `regs::MXCSR`).
            0xae if insn.mem.is_some() && matches!(insn.ext(), 2 | 3) => {
                if insn.pfx & decode::OPSIZE != 0 {
                    return Err(Unsupported);
                }
                self.rm(insn, next)?;
                if insn.ext() == 2 {
                    self.ldmxcsr()?
                } else {
                    self.stmxcsr()?
                }
                Ok(Flow::Next)
            }
            0xa3 | 0xab | 0xb3 | 0xbb | 0xba => {
                self.bit_test(insn, size, next)?;
                Ok(Flow::Next)
            }
            0xa4 | 0xa5 | 0xac | 0xad if size >= 4 => {
                let dst = self.rm(insn, next)?;
                let count = (op & 1 == 0).then_some(insn.imm as u8);
                self.double_shift(insn, size, dst, op < 0xa8, count)?;
                Ok(Flow::Next)
            }
            0xbc | 0xbd => {
                let src = self.rm(insn, next)?;
                self.bit_scan(insn, size, src, op == 0xbd)?;
                Ok(Flow::Next)
            }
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
            0x80..=0x8f => self.jcc(op & 15, self.target(next.wrapping_add(insn.imm)), next),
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
            0xaf => {
                let src = self.rm(insn, next)?;
                self.imul(insn, size, src, None)?;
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

    /// NZCV from a result's N and Z (`res`, its low `size` bytes,
    /// zero-extended above) and C and V from registers holding 0 or 1
    /// (`v` None: V clear); PF from the result and AF clear, as the
    /// interpreter leaves them after a shift or a multiplication. Uses T3
    /// (none of the arguments may be T3).
    fn set_flags(&mut self, size: u8, res: R, c: R, v: Option<R>) -> Result<(), Unsupported> {
        if size >= 4 {
            self.e(a64::ands_reg(width(size), XZR, res, res))?;
        } else {
            self.e(a64::lsl_imm(W::W32, T3, res, 32 - 8 * u32::from(size)))?;
            self.e(a64::ands_reg(W::W32, XZR, T3, T3))?;
        }
        self.e(a64::mrs_nzcv(T3))?;
        self.e(a64::orr_shifted(W::X64, T3, T3, c, Shift::Lsl, 29))?;
        if let Some(v) = v {
            self.e(a64::orr_shifted(W::X64, T3, T3, v, Shift::Lsl, 28))?;
        }
        self.e(a64::msr_nzcv(T3))?;
        self.e(a64::mov_reg(W::X64, PF_SRC, res))?;
        self.e(a64::mov_reg(W::X64, AF_SRC, res))?;
        self.inv = false;
        Ok(())
    }

    /// C and V from registers holding 0 or 1, the other flags kept (C's
    /// polarity must be x86's: `normal` first). Uses T3.
    fn set_cv(&mut self, c: R, v: R) -> Result<(), Unsupported> {
        self.e(a64::mrs_nzcv(T3))?;
        self.e(a64::bfi(W::X64, T3, c, 29, 1))?;
        self.e(a64::bfi(W::X64, T3, v, 28, 1))?;
        self.e(a64::msr_nzcv(T3))
    }

    /// Group 2 (C0, C1, D0-D3): ROL, ROR, SHL, SHR and SAR of `dst` by
    /// `count` (an immediate or 1), or by CL (`None`: 32 and 64 bits
    /// only). The flags as the interpreter's (`x64emu::exec::shift`): a
    /// zero count changes none, a rotation only CF and OF, a shift all
    /// six (OF 0 after SAR, AF 0). RCL and RCR are the interpreter's.
    fn shift(&mut self, insn: &Insn, size: u8, dst: Loc, count: Option<u8>) -> Tr0 {
        let op = insn.ext();
        if matches!(op, 2 | 3) {
            return Err(Unsupported);
        }
        let bits = 8 * u32::from(size);
        let w = width(size);
        let rotate = matches!(op, 0 | 1);
        // OF last, over the operand's temporary (SCRATCH is the polarity
        // flip's without FEAT_FlagM).
        let (res, cf, of) = (T2, T4, T1);
        let Some(count) = count else {
            return self.shift_cl(insn, size, dst);
        };
        let c = u32::from(count) & if size == 8 { 0x3f } else { 0x1f };
        if c == 0 {
            // Nothing changes but a 32-bit register's upper half (the
            // interpreter writes the operand back; to memory, that is a
            // store a read-only page refuses: the interpreter's).
            if let Loc::Mem = dst {
                return Err(Unsupported);
            }
            let a = self.get(insn, dst, size, T1)?;
            return self.put(insn, dst, size, a);
        }
        let a = self.get(insn, dst, size, T1)?;
        let narrow = size < 4;
        match op {
            4 | 6 => {
                if c >= bits {
                    self.e(a64::mov_reg(W::X64, res, XZR))?;
                    if c == bits {
                        self.e(a64::ubfx(W::X64, cf, a, 0, 1))?;
                    } else {
                        self.e(a64::mov_reg(W::X64, cf, XZR))?;
                    }
                } else {
                    self.e(a64::lsl_imm(w, res, a, c))?;
                    if narrow {
                        self.e(a64::ubfx(W::W32, res, res, 0, bits))?;
                    }
                    self.e(a64::ubfx(W::X64, cf, a, bits - c, 1))?;
                }
                self.e(a64::ubfx(W::X64, of, res, bits - 1, 1))?;
                self.e(a64::eor_reg(W::X64, of, of, cf))?;
            }
            5 => {
                if c >= bits {
                    self.e(a64::mov_reg(W::X64, res, XZR))?;
                    if c == bits {
                        self.e(a64::ubfx(W::X64, cf, a, bits - 1, 1))?;
                    } else {
                        self.e(a64::mov_reg(W::X64, cf, XZR))?;
                    }
                } else {
                    self.e(a64::lsr_imm(w, res, a, c))?;
                    self.e(a64::ubfx(W::X64, cf, a, c - 1, 1))?;
                }
                self.e(a64::ubfx(W::X64, of, a, bits - 1, 1))?;
            }
            7 => {
                let n = c.min(bits - 1);
                if narrow {
                    self.e(a64::sbfx(W::W32, res, a, 0, bits))?;
                    self.e(a64::asr_imm(W::W32, res, res, n))?;
                    self.e(a64::ubfx(W::W32, res, res, 0, bits))?;
                } else {
                    self.e(a64::asr_imm(w, res, a, n))?;
                }
                self.e(a64::ubfx(W::X64, cf, a, c.min(bits) - 1, 1))?;
            }
            _ => {
                // ROL by n is ROR by bits - n.
                let n = c % bits;
                let right = if op == 0 { (bits - n) % bits } else { n };
                if right == 0 {
                    self.e(a64::mov_reg(W::X64, res, a))?;
                } else if narrow {
                    self.e(a64::lsr_imm(W::W32, T3, a, right))?;
                    self.e(a64::orr_shifted(W::W32, res, T3, a, Shift::Lsl, bits - right))?;
                    self.e(a64::ubfx(W::W32, res, res, 0, bits))?;
                } else {
                    self.e(a64::extr(w, res, a, a, right))?;
                }
                if op == 0 {
                    self.e(a64::ubfx(W::X64, cf, res, 0, 1))?;
                    self.e(a64::ubfx(W::X64, of, res, bits - 1, 1))?;
                } else {
                    self.e(a64::ubfx(W::X64, cf, res, bits - 1, 1))?;
                    self.e(a64::ubfx(W::X64, of, res, bits - 2, 1))?;
                }
                self.e(a64::eor_reg(W::X64, of, of, cf))?;
            }
        }
        self.put(insn, dst, size, res)?;
        if rotate {
            // After the store (a fault there maps to the polarity at the
            // instruction's start).
            self.normal()?;
            self.set_cv(cf, of)
        } else {
            self.set_flags(size, res, cf, (op != 7).then_some(of))
        }
    }

    /// A shift or rotation of 32 or 64 bits by CL (masked to 5 or 6
    /// bits): a zero count leaves the flags (the operand is still written
    /// back).
    fn shift_cl(&mut self, insn: &Insn, size: u8, dst: Loc) -> Tr0 {
        let op = insn.ext();
        let narrow = size < 4;
        // RCL, RCR: the interpreter's.
        if op == 2 || op == 3 {
            return Err(Unsupported);
        }
        let bits = 8 * u32::from(size);
        let w = width(size);
        let (res, cf, of, cnt) = (T2, T4, T1, T3);
        let m = a64::logical_imm(W::W32, if narrow { 0x1f } else { u64::from(bits - 1) })
            .ok_or(Unsupported)?;
        self.e(a64::and_imm(W::W32, cnt, gpr(1), m))?;
        let a = self.get(insn, dst, size, T1)?;
        if narrow && op < 2 {
            // ROL, ROR of 8 and 16 bits (by the count modulo the width):
            // the operand repeated through a W register (four bytes, two
            // halfwords), which a 32-bit rotation by the count rotates as
            // the narrow one in its low bits; CF and OF as the wide ones'.
            let rep = cf;
            self.e(a64::mov_reg(W::W32, rep, a))?;
            if bits == 8 {
                self.e(a64::bfi(W::W32, rep, rep, 8, 8))?;
            }
            self.e(a64::bfi(W::W32, rep, rep, 16, 16))?;
            if op == 0 {
                self.e(a64::sub_reg(W::W32, of, XZR, cnt))?;
                self.e(a64::rorv(W::W32, res, rep, of))?;
                self.e(a64::ubfx(W::X64, cf, res, 0, 1))?;
                self.e(a64::ubfx(W::X64, of, res, bits - 1, 1))?;
            } else {
                self.e(a64::rorv(W::W32, res, rep, cnt))?;
                self.e(a64::ubfx(W::X64, cf, res, bits - 1, 1))?;
                self.e(a64::ubfx(W::X64, of, res, bits - 2, 1))?;
            }
            self.e(a64::eor_reg(W::X64, of, of, cf))?;
            return self.shift_cl_end(insn, size, dst, op, (res, cf, of, cnt));
        }
        if narrow {
            // 8 and 16 bits by a count up to 31, past the width: in 64
            // bits, where the operand (zero-extended) shifted by it still
            // holds the bit CF takes, and SAR's sign fills.
            match op {
                4 | 6 => {
                    self.e(a64::lslv(W::X64, cf, a, cnt))?;
                    self.e(a64::ubfx(W::X64, res, cf, 0, bits))?;
                    self.e(a64::ubfx(W::X64, cf, cf, bits, 1))?;
                    self.e(a64::ubfx(W::X64, of, res, bits - 1, 1))?;
                    self.e(a64::eor_reg(W::X64, of, of, cf))?;
                }
                5 => {
                    self.e(a64::lsrv(W::X64, res, a, cnt))?;
                    self.e(a64::sub_imm(W::W32, cf, cnt, 1))?;
                    self.e(a64::lsrv(W::X64, cf, a, cf))?;
                    self.e(a64::ubfx(W::X64, cf, cf, 0, 1))?;
                    self.e(a64::ubfx(W::X64, of, a, bits - 1, 1))?;
                }
                _ => {
                    self.e(a64::sbfx(W::X64, res, a, 0, bits))?;
                    self.e(a64::sub_imm(W::W32, cf, cnt, 1))?;
                    self.e(a64::asrv(W::X64, cf, res, cf))?;
                    self.e(a64::ubfx(W::X64, cf, cf, 0, 1))?;
                    self.e(a64::asrv(W::X64, res, res, cnt))?;
                    self.e(a64::ubfx(W::X64, res, res, 0, bits))?;
                }
            }
            return self.shift_cl_end(insn, size, dst, op, (res, cf, of, cnt));
        }
        match op {
            4 | 6 => {
                self.e(a64::lslv(w, res, a, cnt))?;
                // CF: bit bits - count, a right shift by -count.
                self.e(a64::sub_reg(W::W32, cf, XZR, cnt))?;
                self.e(a64::lsrv(w, cf, a, cf))?;
                self.e(a64::ubfx(W::X64, cf, cf, 0, 1))?;
                self.e(a64::ubfx(W::X64, of, res, bits - 1, 1))?;
                self.e(a64::eor_reg(W::X64, of, of, cf))?;
            }
            5 | 7 => {
                self.e(if op == 5 {
                    a64::lsrv(w, res, a, cnt)
                } else {
                    a64::asrv(w, res, a, cnt)
                })?;
                self.e(a64::sub_imm(W::W32, cf, cnt, 1))?;
                self.e(a64::lsrv(w, cf, a, cf))?;
                self.e(a64::ubfx(W::X64, cf, cf, 0, 1))?;
                self.e(a64::ubfx(W::X64, of, a, bits - 1, 1))?;
            }
            0 => {
                self.e(a64::sub_reg(W::W32, cf, XZR, cnt))?;
                self.e(a64::rorv(w, res, a, cf))?;
                self.e(a64::ubfx(W::X64, cf, res, 0, 1))?;
                self.e(a64::ubfx(W::X64, of, res, bits - 1, 1))?;
                self.e(a64::eor_reg(W::X64, of, of, cf))?;
            }
            _ => {
                self.e(a64::rorv(w, res, a, cnt))?;
                self.e(a64::ubfx(W::X64, cf, res, bits - 1, 1))?;
                self.e(a64::ubfx(W::X64, of, res, bits - 2, 1))?;
                self.e(a64::eor_reg(W::X64, of, of, cf))?;
            }
        }
        self.shift_cl_end(insn, size, dst, op, (res, cf, of, cnt))
    }

    /// A shift by CL's end: the result stored, then its flags unless the
    /// count (in `cnt`) is zero.
    fn shift_cl_end(
        &mut self,
        insn: &Insn,
        size: u8,
        dst: Loc,
        op: u8,
        (res, cf, of, cnt): (R, R, R, R),
    ) -> Tr0 {
        self.put(insn, dst, size, res)?;
        // Both paths (a zero count or not) with C as x86's, after the
        // store.
        self.normal()?;
        let skip = self.a.len();
        self.e(0)?;
        match op {
            0 | 1 => self.set_cv(cf, of)?,
            _ => self.set_flags(size, res, cf, (op != 7).then_some(of))?,
        }
        let to = self.a.len();
        self.a.patch(skip, a64::cbz(W::W32, cnt, (to - skip) as i32));
        Ok(())
    }

    /// SHLD (`left`) and SHRD (0F A4 A5 AC AD) of 32 and 64 bits, by an
    /// immediate (`count`) or CL: `dst` shifted, the register operand's
    /// bits shifted in. The flags as the interpreter's
    /// (`x64emu::exec::double_shift`): a zero count changes none (a
    /// register is still written back), else CF the last bit out, OF
    /// whether the sign changed, SF ZF PF from the result, AF clear. The
    /// count, masked to 5 or 6 bits, is always below the width (16 bits,
    /// where it is not, are the interpreter's).
    fn double_shift(
        &mut self,
        insn: &Insn,
        size: u8,
        dst: Loc,
        left: bool,
        count: Option<u8>,
    ) -> Tr0 {
        let bits = 8 * u32::from(size);
        let w = width(size);
        let src = gpr(insn.reg());
        let (res, cf, of) = (T2, T4, T1);
        let Some(count) = count else {
            return self.double_shift_cl(insn, size, dst, left);
        };
        let c = u32::from(count) & (bits - 1);
        if c == 0 {
            if let Loc::Mem = dst {
                return Err(Unsupported);
            }
            let a = self.get(insn, dst, size, T1)?;
            return self.put(insn, dst, size, a);
        }
        let a = self.get(insn, dst, size, T1)?;
        // dst:src >> (bits - c) to the left, src:dst >> c to the right.
        if left {
            self.e(a64::extr(w, res, a, src, bits - c))?;
            self.e(a64::ubfx(W::X64, cf, a, bits - c, 1))?;
        } else {
            self.e(a64::extr(w, res, src, a, c))?;
            self.e(a64::ubfx(W::X64, cf, a, c - 1, 1))?;
        }
        self.e(a64::eor_reg(w, of, res, a))?;
        self.e(a64::ubfx(W::X64, of, of, bits - 1, 1))?;
        self.put(insn, dst, size, res)?;
        self.set_flags(size, res, cf, Some(of))
    }

    /// `double_shift` by CL: the register's bits come in by a shift of
    /// one then of bits - 1 - count, which is 0 for a zero count, whose
    /// flags are skipped (the operand is still written back).
    fn double_shift_cl(&mut self, insn: &Insn, size: u8, dst: Loc, left: bool) -> Tr0 {
        let bits = 8 * u32::from(size);
        let w = width(size);
        let src = gpr(insn.reg());
        let (res, cf, of, cnt) = (T2, T4, T1, T3);
        let m = a64::logical_imm(W::W32, u64::from(bits - 1)).ok_or(Unsupported)?;
        self.e(a64::and_imm(W::W32, cnt, gpr(1), m))?;
        let a = self.get(insn, dst, size, T1)?;
        self.e(a64::movz(W::X64, cf, bits - 1, 0))?;
        self.e(a64::sub_reg(W::W32, cf, cf, cnt))?;
        if left {
            self.e(a64::lsr_imm(w, res, src, 1))?;
            self.e(a64::lsrv(w, res, res, cf))?;
            self.e(a64::lslv(w, cf, a, cnt))?;
            self.e(a64::orr_reg(w, res, res, cf))?;
            // CF: bit bits - count, a right shift by -count.
            self.e(a64::sub_reg(W::W32, cf, XZR, cnt))?;
            self.e(a64::lsrv(w, cf, a, cf))?;
        } else {
            self.e(a64::lsl_imm(w, res, src, 1))?;
            self.e(a64::lslv(w, res, res, cf))?;
            self.e(a64::lsrv(w, cf, a, cnt))?;
            self.e(a64::orr_reg(w, res, res, cf))?;
            // CF: bit count - 1.
            self.e(a64::sub_imm(W::W32, cf, cnt, 1))?;
            self.e(a64::lsrv(w, cf, a, cf))?;
        }
        self.e(a64::ubfx(W::X64, cf, cf, 0, 1))?;
        self.e(a64::eor_reg(w, of, res, a))?;
        self.e(a64::ubfx(W::X64, of, of, bits - 1, 1))?;
        self.put(insn, dst, size, res)?;
        // Both paths (a zero count or not) with C as x86's, after the
        // store.
        self.normal()?;
        let skip = self.a.len();
        self.e(0)?;
        self.set_flags(size, res, cf, Some(of))?;
        let to = self.a.len();
        self.a.patch(skip, a64::cbz(W::W32, cnt, (to - skip) as i32));
        Ok(())
    }

    /// IMUL reg, r/m (0F AF) and IMUL reg, r/m, imm (69, 6B): the low
    /// half of the signed product; CF = OF = whether it overflowed, SF,
    /// ZF and PF from it, AF clear (the interpreter's).
    fn imul(&mut self, insn: &Insn, size: u8, src: Loc, imm: Option<u64>) -> Tr0 {
        let a = self.get(insn, src, size, T1)?;
        let b = match imm {
            Some(v) => {
                self.a.mov_imm(T2, v)?;
                T2
            }
            None => self.get(insn, Loc::Reg(insn.reg()), size, T2)?,
        };
        let (res, ovf) = (T4, T1);
        match size {
            8 => {
                self.e(a64::mul(W::X64, res, a, b))?;
                self.e(a64::smulh(T3, a, b))?;
                self.e(a64::asr_imm(W::X64, SCRATCH, res, 63))?;
                self.e(a64::subs_reg(W::X64, XZR, T3, SCRATCH))?;
            }
            4 => {
                self.e(a64::smaddl(res, a, b, XZR))?;
                self.e(a64::sxt(W::X64, SCRATCH, res, 32))?;
                self.e(a64::subs_reg(W::X64, XZR, res, SCRATCH))?;
                self.e(a64::mov_reg(W::W32, res, res))?;
            }
            2 => {
                self.e(a64::sxt(W::W32, T3, a, 16))?;
                self.e(a64::sxt(W::W32, SCRATCH, b, 16))?;
                self.e(a64::mul(W::W32, res, T3, SCRATCH))?;
                self.e(a64::sxt(W::W32, SCRATCH, res, 16))?;
                self.e(a64::subs_reg(W::W32, XZR, res, SCRATCH))?;
                self.e(a64::ubfx(W::W32, res, res, 0, 16))?;
            }
            _ => return Err(Unsupported),
        }
        self.e(a64::cset(W::X64, ovf, Cond::Ne))?;
        self.put(insn, Loc::Reg(insn.reg()), size, res)?;
        self.set_flags(size, res, ovf, Some(ovf))
    }

    /// MUL and IMUL r/m (F7 /4, /5) of 32 and 64 bits: rdx:rax = rax *
    /// r/m; CF = OF = whether the high half is needed, SF, ZF and PF from
    /// the low half, AF clear (the interpreter's).
    fn mul_wide(&mut self, insn: &Insn, size: u8, src: Loc, signed: bool) -> Tr0 {
        if size < 4 {
            return Err(Unsupported);
        }
        let b = self.get(insn, src, size, T1)?;
        let (lo, hi, ovf) = (T2, T3, T4);
        let a = gpr(0);
        if size == 8 {
            self.e(a64::mul(W::X64, lo, a, b))?;
            self.e(if signed { a64::smulh(hi, a, b) } else { a64::umulh(hi, a, b) })?;
            if signed {
                self.e(a64::asr_imm(W::X64, SCRATCH, lo, 63))?;
                self.e(a64::subs_reg(W::X64, XZR, hi, SCRATCH))?;
            } else {
                self.e(a64::subs_reg(W::X64, XZR, hi, XZR))?;
            }
        } else {
            self.e(if signed { a64::smaddl(lo, a, b, XZR) } else { a64::umaddl(lo, a, b, XZR) })?;
            self.e(a64::lsr_imm(W::X64, hi, lo, 32))?;
            if signed {
                self.e(a64::sxt(W::X64, SCRATCH, lo, 32))?;
                self.e(a64::subs_reg(W::X64, XZR, lo, SCRATCH))?;
            } else {
                self.e(a64::subs_reg(W::X64, XZR, hi, XZR))?;
            }
            self.e(a64::mov_reg(W::W32, lo, lo))?;
        }
        self.e(a64::cset(W::X64, ovf, Cond::Ne))?;
        self.e(a64::mov_reg(W::X64, gpr(0), lo))?;
        self.e(a64::mov_reg(W::X64, gpr(2), hi))?;
        // T3 is `set_flags`' own: the flags from rax.
        self.set_flags(size, gpr(0), ovf, Some(ovf))
    }

    /// PUSHF (64 bits): RFLAGS composed from NZCV (C in x86's sense),
    /// PF's and AF's sources and the other bits, VM and RF read as 0 (the
    /// interpreter's), then pushed.
    fn pushf(&mut self) -> Tr0 {
        let (f, nz, t) = (T1, T2, T3);
        let keep = a64::logical_imm(W::X64, !(3u64 << 16)).ok_or(Unsupported)?;
        let two = a64::logical_imm(W::X64, 2).ok_or(Unsupported)?;
        let szf =
            a64::logical_imm(W::X64, x64emu::flags::SF | x64emu::flags::ZF).ok_or(Unsupported)?;
        let one = a64::logical_imm(W::X64, 1).ok_or(Unsupported)?;
        let af = a64::logical_imm(W::X64, x64emu::flags::AF).ok_or(Unsupported)?;
        self.e(a64::and_imm(W::X64, f, OTHER, keep))?;
        self.e(a64::orr_imm(W::X64, f, f, two))?;
        self.e(a64::mrs_nzcv(nz))?;
        // N and Z at bits 31 and 30 are SF and ZF's 7 and 6.
        self.e(a64::lsr_imm(W::X64, t, nz, 24))?;
        self.e(a64::and_imm(W::X64, t, t, szf))?;
        self.e(a64::orr_reg(W::X64, f, f, t))?;
        self.e(a64::ubfx(W::X64, t, nz, 29, 1))?;
        if self.inv {
            self.e(a64::eor_imm(W::X64, t, t, one))?;
        }
        self.e(a64::orr_reg(W::X64, f, f, t))?;
        self.e(a64::ubfx(W::X64, t, nz, 28, 1))?;
        self.e(a64::orr_shifted(W::X64, f, f, t, Shift::Lsl, 11))?;
        self.cond_value(0xa, t)?;
        self.e(a64::orr_shifted(W::X64, f, f, t, Shift::Lsl, 2))?;
        self.e(a64::eor_reg(W::X64, t, AF_SRC, PF_SRC))?;
        self.e(a64::and_imm(W::X64, t, t, af))?;
        self.e(a64::orr_reg(W::X64, f, f, t))?;
        self.push(f)
    }

    /// POPF (64 bits): the status flags and what else user mode may
    /// change (TF, DF, AC, ID, NT; IF and IOPL are kept, the
    /// interpreter's `USER_WRITABLE`) from the popped value. It ends the
    /// block: a TF it sets must reach the kernel's loop, which runs the
    /// interpreter (the trap after the next instruction), so that exit is
    /// never linked.
    fn popf(&mut self, next: u64) -> Tr {
        let v = T1;
        let n = self.slot();
        let writable = x64emu::flags::USER_WRITABLE & !x64emu::flags::STATUS & mask(n);
        let one = a64::logical_imm(W::X64, 1).ok_or(Unsupported)?;
        let af = a64::logical_imm(W::X64, x64emu::flags::AF).ok_or(Unsupported)?;
        let at = self.sp_addr(T0)?;
        self.load(n, v, at)?;
        self.sp_up(u64::from(n))?;
        self.a.mov_imm(T3, writable)?;
        self.e(a64::and_reg(W::X64, T2, v, T3))?;
        self.e(a64::bic_reg(W::X64, OTHER, OTHER, T3))?;
        self.e(a64::orr_reg(W::X64, OTHER, OTHER, T2))?;
        // SF and ZF (7, 6) to N and Z, CF to C, OF (11) to V.
        self.e(a64::ubfx(W::X64, T2, v, 6, 2))?;
        self.e(a64::lsl_imm(W::X64, T2, T2, 30))?;
        self.e(a64::ubfx(W::X64, T3, v, 0, 1))?;
        self.e(a64::orr_shifted(W::X64, T2, T2, T3, Shift::Lsl, 29))?;
        self.e(a64::ubfx(W::X64, T3, v, 11, 1))?;
        self.e(a64::orr_shifted(W::X64, T2, T2, T3, Shift::Lsl, 28))?;
        self.e(a64::msr_nzcv(T2))?;
        self.inv = false;
        // PF from an even source (0) when set, an odd one (1) when not; AF
        // bit 4 of AF_SRC ^ PF_SRC.
        self.e(a64::ubfx(W::X64, T3, v, 2, 1))?;
        self.e(a64::eor_imm(W::X64, PF_SRC, T3, one))?;
        self.e(a64::and_imm(W::X64, T3, v, af))?;
        self.e(a64::eor_reg(W::X64, AF_SRC, PF_SRC, T3))?;
        let trap = self.a.len();
        self.e(0)?;
        self.a.mov_imm(RIP, next)?;
        self.e(a64::svc(exit::NEXT))?;
        let to = self.a.len();
        self.a.patch(trap, a64::tbz(v, 8, (to - trap) as i32));
        self.exit_to(next, exit::NEXT)?;
        Ok(Flow::End)
    }

    /// LDMXCSR m32 (its address in T0): MXCSR (`regs::MXCSR`) and what
    /// the processor's floating point takes from it, as the kernel sets
    /// them at an entry (`regs::fp`): FPCR = FZ and RC's rounding, FPSR =
    /// IXC for PE, IDC when PE is unmasked. A reserved bit set falls back
    /// (the interpreter raises #GP).
    fn ldmxcsr(&mut self) -> Tr0 {
        let v = T1;
        let fz = a64::logical_imm(W::X64, regs::fp::FZ).ok_or(Unsupported)?;
        let one = a64::logical_imm(W::X64, 1).ok_or(Unsupported)?;
        self.load(4, v, T0)?;
        self.e(a64::lsr_imm(W::W32, T2, v, 16))?;
        let reserved = self.a.len();
        self.e(0)?;
        // RC (bits 13, 14: nearest, down, up, zero) to RMode (RN, RM, RP,
        // RZ: 0, 2, 1, 3): its two bits swapped.
        self.e(a64::ubfx(W::X64, T2, v, 13, 1))?;
        self.e(a64::ubfx(W::X64, T3, v, 14, 1))?;
        self.e(a64::orr_shifted(W::X64, T2, T3, T2, Shift::Lsl, 1))?;
        self.e(a64::lsl_imm(W::X64, T2, T2, regs::fp::RMODE_SHIFT))?;
        self.e(a64::orr_imm(W::X64, T2, T2, fz))?;
        self.e(a64::msr_fpcr(T2))?;
        // PE (5) to IXC (4); PM (12) clear to IDC (7).
        self.e(a64::ubfx(W::X64, T2, v, 5, 1))?;
        self.e(a64::ubfx(W::X64, T3, v, 12, 1))?;
        self.e(a64::eor_imm(W::X64, T3, T3, one))?;
        self.e(a64::lsl_imm(W::X64, T3, T3, 7))?;
        self.e(a64::orr_shifted(W::X64, T2, T3, T2, Shift::Lsl, 4))?;
        self.e(a64::msr_fpsr(T2))?;
        self.e(a64::mov_reg(W::W32, regs::MXCSR, v))?;
        self.e(a64::b(2))?;
        let fb = self.a.len();
        self.e(a64::svc(exit::FALLBACK))?;
        self.a.patch(reserved, a64::cbnz(W::W32, T2, (fb - reserved) as i32));
        Ok(())
    }

    /// STMXCSR m32 (its address in T0): MXCSR with PE where the processor
    /// has been inexact since the entry or the last LDMXCSR (FPSR.IXC).
    fn stmxcsr(&mut self) -> Tr0 {
        self.e(a64::mrs_fpsr(T2))?;
        self.e(a64::ubfx(W::X64, T2, T2, 4, 1))?;
        self.e(a64::orr_shifted(W::W32, T1, regs::MXCSR, T2, Shift::Lsl, 5))?;
        self.store(4, T1, T0)
    }

    /// MOVS and STOS, with REP (F3 or F2: the same for them) or not, of
    /// every size, rsi and rdi stepping by the size, down when DF. The
    /// accesses are plain loads and stores between two DMB ISH: x86's
    /// fast-string operations may make a string instruction's own stores
    /// in any order (Intel SDM Vol. 3A, Memory Ordering, "Fast-String
    /// Operation and Out-of-Order Stores"), not with the accesses before
    /// and after it. A REP is restartable, as
    /// x86's is at a fault or an interrupt: each iteration's load and
    /// store come before its registers move, so a fault in the middle
    /// leaves rsi, rdi and rcx at the faulting element, and the
    /// interpreter runs the instruction from there (raising the fault, or
    /// going on). It stops after `x64emu::exec::REP_CHUNK` iterations, as
    /// the interpreter's step does, by an exit to itself (a NEXT linked
    /// like any: the budget and the IRQ's mark are taken at that block's
    /// entry), and ends its block. A segment override or a 32-bit address
    /// size is the interpreter's. In 32-bit code esi, edi and ecx are
    /// the registers (32 bits, wrapping; each element's address their
    /// zero-extension).
    fn string(&mut self, insn: &Insn, rip: u64, next: u64) -> Tr {
        if insn.seg != Seg::None || insn.pfx & decode::ADDRSIZE != 0 {
            return Err(Unsupported);
        }
        let size = if insn.op & 1 == 0 { 1 } else { insn.osize() };
        let movs = insn.op <= 0xa5;
        let rep = insn.rep != 0;
        let (rsi, rdi, rcx) = (gpr(6), gpr(7), gpr(1));
        let (v, chunk, step) = (T1, T2, T4);
        // The registers' width, and an element's address: the register,
        // or in 32-bit code its low half zero-extended into T0.
        let aw = if self.opt.m32 { W::W32 } else { W::X64 };
        let addr = |me: &mut Self, r: R| -> Result<R, Unsupported> {
            if me.opt.m32 {
                me.e(a64::mov_reg(W::W32, T0, r))?;
                Ok(T0)
            } else {
                Ok(r)
            }
        };
        // The step: the size, its negation when DF.
        self.e(a64::ubfx(W::X64, T3, OTHER, 10, 1))?;
        self.e(a64::movz(W::X64, step, u32::from(size), 0))?;
        self.e(a64::sub_shifted(
            W::X64,
            step,
            step,
            T3,
            Shift::Lsl,
            u32::from(size).trailing_zeros() + 1,
        ))?;
        self.e(a64::DMB_ISH)?;
        if rep {
            self.e(a64::movz(W::X64, chunk, x64emu::exec::REP_CHUNK as u32, 0))?;
        }
        // The loop: `cbz rcx, end; cbz chunk, end` (patched), the element,
        // the counts, back.
        let top = self.a.len();
        if rep {
            self.e(0)?;
            self.e(0)?;
        }
        let at = Size::of(size);
        // An element is a plain access: in 32-bit code it is tested for
        // running past 4 GiB (`wrap_falls_back`).
        let bytes = u32::from(size);
        if movs {
            let src = addr(self, rsi)?;
            self.wrap_falls_back(src, bytes)?;
            self.e(a64::ldr(at, v, src, 0))?;
            let dst = addr(self, rdi)?;
            self.wrap_falls_back(dst, bytes)?;
            self.e(a64::str(at, v, dst, 0))?;
            self.e(a64::add_reg(aw, rsi, rsi, step))?;
        } else {
            let dst = addr(self, rdi)?;
            self.wrap_falls_back(dst, bytes)?;
            self.e(a64::str(at, gpr(0), dst, 0))?;
        }
        self.e(a64::add_reg(aw, rdi, rdi, step))?;
        if !rep {
            self.e(a64::DMB_ISH)?;
            return Ok(Flow::Next);
        }
        self.e(a64::sub_imm(aw, rcx, rcx, 1))?;
        self.e(a64::sub_imm(W::X64, chunk, chunk, 1))?;
        let back = self.a.len();
        self.e(a64::b(top as i32 - back as i32))?;
        let end = self.a.len();
        self.a.patch(top, a64::cbz(aw, rcx, (end - top) as i32));
        self.a.patch(top + 1, a64::cbz(W::X64, chunk, (end - top - 1) as i32));
        self.e(a64::DMB_ISH)?;
        // A chunk done with rcx left: the instruction again; else on.
        let inv = self.inv;
        let again = self.a.len();
        self.e(0)?;
        self.exit_to(next, exit::NEXT)?;
        let to = self.a.len();
        self.a.patch(again, a64::cbnz(aw, rcx, (to - again) as i32));
        self.inv = inv;
        self.exit_to(rip, exit::NEXT)?;
        Ok(Flow::End)
    }

    /// SCAS (AE, AF) of every size, with REPNE (F2: while not equal) or
    /// REPE (F3: while equal) or neither: al/ax/eax/rax compared with
    /// the element at rdi as CMP does (the interpreter's flags), rdi
    /// stepping by the size (down when DF), rcx counting down; a REP
    /// stops when rcx is 0 (the flags as they were if it was 0 at the
    /// start) or the condition fails. As MOVS's: plain loads between two
    /// DMB ISH, restartable (each element's load before its registers
    /// move, and C kept in the polarity it had at the instruction's
    /// start, which its point records), `REP_CHUNK` elements at a time
    /// by an exit to itself, the end of its block; a segment override or
    /// a 32-bit address size is the interpreter's.
    fn scas(&mut self, insn: &Insn, rip: u64, next: u64) -> Tr {
        if insn.seg != Seg::None || insn.pfx & decode::ADDRSIZE != 0 {
            return Err(Unsupported);
        }
        let size = if insn.op & 1 == 0 { 1 } else { insn.osize() };
        let rep = insn.rep;
        let (rdi, rcx) = (gpr(7), gpr(1));
        // The step in x16 (free until an exit sets it), the chunk's count
        // in T3, the element in T1, al's bits at the top of a W register
        // (8 and 16 bits) in T2.
        let (step, chunk, v, acc) = (RIP, T3, T1, T2);
        let aw = if self.opt.m32 { W::W32 } else { W::X64 };
        let w = width(size);
        let sh = 32 - 8 * u32::from(size.min(4));
        let start_inv = self.inv;
        self.e(a64::ubfx(W::X64, T4, OTHER, 10, 1))?;
        self.e(a64::movz(W::X64, step, u32::from(size), 0))?;
        self.e(a64::sub_shifted(
            W::X64,
            step,
            step,
            T4,
            Shift::Lsl,
            u32::from(size).trailing_zeros() + 1,
        ))?;
        let a = if size < 4 {
            self.e(a64::lsl_imm(W::W32, acc, gpr(0), sh))?;
            acc
        } else {
            gpr(0)
        };
        self.e(a64::DMB_ISH)?;
        if rep != 0 {
            self.e(a64::movz(W::X64, chunk, x64emu::exec::REP_CHUNK as u32, 0))?;
        }
        // `cbz rcx, end; cbz chunk, again` (patched), the element, the
        // counts, the comparison, back while its condition holds.
        let top = self.a.len();
        if rep != 0 {
            self.e(0)?;
            self.e(0)?;
        }
        let at = if self.opt.m32 {
            self.e(a64::mov_reg(W::W32, T0, rdi))?;
            T0
        } else {
            rdi
        };
        self.wrap_falls_back(at, u32::from(size))?;
        self.e(a64::ldr(Size::of(size), v, at, 0))?;
        self.e(a64::add_reg(aw, rdi, rdi, step))?;
        if rep != 0 {
            self.e(a64::sub_imm(aw, rcx, rcx, 1))?;
            self.e(a64::sub_imm(W::X64, chunk, chunk, 1))?;
        }
        // CMP's flags: AF's source a ^ b (bit 4 of it with the result's),
        // PF's the result, NZCV from SUBS (C inverted), at the top of a W
        // register for 8 and 16 bits.
        self.e(a64::eor_reg(W::X64, AF_SRC, gpr(0), v))?;
        if size < 4 {
            self.e(a64::lsl_imm(W::W32, T4, v, sh))?;
            self.e(a64::subs_reg(W::W32, T4, a, T4))?;
            self.e(a64::lsr_imm(W::W32, PF_SRC, T4, sh))?;
        } else {
            self.e(a64::subs_reg(w, PF_SRC, a, v))?;
        }
        self.inv = true;
        if !start_inv {
            self.flip()?;
        }
        if rep == 0 {
            self.e(a64::DMB_ISH)?;
            return Ok(Flow::Next);
        }
        let back = self.a.len();
        let cond = if rep == 0xf2 { Cond::Ne } else { Cond::Eq };
        self.e(a64::b_cond(cond, top as i32 - back as i32))?;
        // Ended: rcx 0 or the condition failed.
        let end = self.a.len();
        self.e(a64::DMB_ISH)?;
        self.exit_to(next, exit::NEXT)?;
        // A chunk done with rcx left and the condition holding: the
        // instruction again.
        let again = self.a.len();
        self.inv = start_inv;
        self.e(a64::DMB_ISH)?;
        self.exit_to(rip, exit::NEXT)?;
        self.a.patch(top, a64::cbz(aw, rcx, (end - top) as i32));
        self.a.patch(top + 1, a64::cbz(W::X64, chunk, (again - top - 1) as i32));
        Ok(Flow::End)
    }

    /// DIV and IDIV (F6 /6 /7, F7 /6 /7): rdx:rax (AX for 8 bits) by
    /// r/m, the quotient into rax (AL), the remainder into rdx (AH); no
    /// flag changes (the interpreter leaves them). The dividend is formed
    /// in 64 bits and divided by UDIV or SDIV: exact for every size but
    /// 64 bits, where only a dividend that fits in rax is (rdx 0, or
    /// rax's sign for IDIV). Where x86 raises #DE (a zero divisor, a
    /// quotient out of range) or the 64-bit dividend does not fit, the
    /// instruction falls back to the interpreter (exit FALLBACK, before
    /// anything is written), which divides 128 bits by 64 and raises #DE
    /// exactly.
    fn div(&mut self, insn: &Insn, size: u8, src: Loc, signed: bool) -> Tr0 {
        let v = self.get(insn, src, size, T1)?;
        let bits = 8 * u32::from(size);
        let (b, n, q, r, t) = (T1, T4, T2, T3, SCRATCH);
        let (rax, rdx) = (gpr(0), gpr(2));
        // The branches to the fallback: (word, register, taken when zero).
        let mut fall = [(0usize, XZR, false); 4];
        let mut falls = 0;
        let mut to_fallback = |me: &mut Self, reg: R, if_zero: bool| -> Tr0 {
            fall[falls] = (me.a.len(), reg, if_zero);
            falls += 1;
            me.e(0)
        };
        // The divisor in 64 bits, zero- or sign-extended.
        let b = if size == 8 {
            v
        } else if signed {
            self.e(a64::sxt(W::X64, b, v, bits))?;
            b
        } else {
            if v != b {
                self.e(a64::mov_reg(W::W32, b, v))?;
            }
            b
        };
        to_fallback(self, b, true)?;
        // The dividend in 64 bits.
        let n = match size {
            8 => {
                if signed {
                    self.e(a64::eor_shifted(W::X64, t, rdx, rax, Shift::Asr, 63))?;
                    to_fallback(self, t, false)?;
                    // The most negative by -1: #DE.
                    self.e(a64::add_imm(W::X64, t, b, 1))?;
                    self.e(a64::cbnz(W::X64, t, 3))?;
                    let min = a64::logical_imm(W::X64, 1 << 63).ok_or(Unsupported)?;
                    self.e(a64::eor_imm(W::X64, t, rax, min))?;
                    to_fallback(self, t, true)?;
                } else {
                    to_fallback(self, rdx, false)?;
                }
                rax
            }
            4 => {
                self.e(a64::mov_reg(W::W32, n, rax))?;
                self.e(a64::orr_shifted(W::X64, n, n, rdx, Shift::Lsl, 32))?;
                n
            }
            2 => {
                self.e(a64::ubfx(W::X64, n, rax, 0, 16))?;
                self.e(a64::bfi(W::X64, n, rdx, 16, 16))?;
                if signed {
                    self.e(a64::sxt(W::X64, n, n, 32))?;
                }
                n
            }
            _ => {
                if signed {
                    self.e(a64::sxt(W::X64, n, rax, 16))?;
                } else {
                    self.e(a64::ubfx(W::X64, n, rax, 0, 16))?;
                }
                n
            }
        };
        self.e(if signed { a64::sdiv(W::X64, q, n, b) } else { a64::udiv(W::X64, q, n, b) })?;
        if size < 8 {
            // The quotient must fit the operand's size.
            if signed {
                self.e(a64::sxt(W::X64, t, q, bits))?;
                self.e(a64::eor_reg(W::X64, t, t, q))?;
            } else {
                self.e(a64::lsr_imm(W::X64, t, q, bits))?;
            }
            to_fallback(self, t, false)?;
        }
        self.e(a64::msub(W::X64, r, q, b, n))?;
        match size {
            8 => {
                self.e(a64::mov_reg(W::X64, rax, q))?;
                self.e(a64::mov_reg(W::X64, rdx, r))?;
            }
            4 => {
                self.e(a64::mov_reg(W::W32, rax, q))?;
                self.e(a64::mov_reg(W::W32, rdx, r))?;
            }
            2 => {
                self.e(a64::bfi(W::X64, rax, q, 0, 16))?;
                self.e(a64::bfi(W::X64, rdx, r, 0, 16))?;
            }
            _ => {
                self.e(a64::bfi(W::X64, rax, q, 0, 8))?;
                self.e(a64::bfi(W::X64, rax, r, 8, 8))?;
            }
        }
        self.e(a64::b(2))?;
        let fb = self.a.len();
        self.e(a64::svc(exit::FALLBACK))?;
        for &(at, reg, if_zero) in &fall[..falls] {
            let off = (fb - at) as i32;
            self.a.patch(
                at,
                if if_zero { a64::cbz(W::X64, reg, off) } else { a64::cbnz(W::X64, reg, off) },
            );
        }
        Ok(())
    }

    /// BT, BTS, BTR, BTC (0F A3, AB, B3, BB with a register's bit offset,
    /// a register operand only; 0F BA /4-/7 with an immediate's): CF the
    /// bit, the other flags kept (the interpreter's).
    fn bit_test(&mut self, insn: &Insn, size: u8, next: u64) -> Tr0 {
        if size < 2 || (insn.op != 0xba && insn.mem.is_some()) {
            // A register offset into memory reaches beyond the operand:
            // the interpreter's.
            return Err(Unsupported);
        }
        let kind = if insn.op == 0xba {
            if insn.ext() < 4 {
                return Err(Unsupported);
            }
            insn.ext() - 4
        } else {
            (insn.op >> 3) & 3
        };
        let bits = 8 * u32::from(size);
        let dst = self.rm(insn, next)?;
        let v = self.get(insn, dst, size, T1)?;
        let (bit, cf) = (T3, T4);
        if insn.op == 0xba {
            self.a.mov_imm(bit, insn.imm & u64::from(bits - 1))?;
        } else {
            let m = a64::logical_imm(W::W32, u64::from(bits - 1)).ok_or(Unsupported)?;
            self.e(a64::and_imm(W::W32, bit, gpr(insn.reg()), m))?;
        }
        self.e(a64::lsrv(W::X64, cf, v, bit))?;
        self.e(a64::ubfx(W::X64, cf, cf, 0, 1))?;
        if kind != 0 {
            // The bit's mask, then the operand with it set, cleared or
            // flipped.
            self.e(a64::movz(W::X64, T2, 1, 0))?;
            self.e(a64::lslv(W::X64, T2, T2, bit))?;
            self.e(match kind {
                1 => a64::orr_reg(W::X64, T2, v, T2),
                2 => a64::bic_reg(W::X64, T2, v, T2),
                _ => a64::eor_reg(W::X64, T2, v, T2),
            })?;
            self.put(insn, dst, size, T2)?;
        }
        // After the store: C as x86's, then CF alone.
        self.normal()?;
        self.e(a64::mrs_nzcv(T3))?;
        self.e(a64::bfi(W::X64, T3, cf, 29, 1))?;
        self.e(a64::msr_nzcv(T3))
    }

    /// BSF and BSR (and F3 0F BC/BD, the same in the profile): a zero
    /// source sets ZF alone and leaves the destination as it is (not even
    /// a 32-bit one's upper half cleared); else the bit's index, every
    /// status flag clear (the interpreter's).
    fn bit_scan(&mut self, insn: &Insn, size: u8, src: Loc, reverse: bool) -> Tr0 {
        if size < 2 {
            return Err(Unsupported);
        }
        let v = self.get(insn, src, size, T1)?;
        // Both paths with C as x86's (after the load).
        self.normal()?;
        let zero = self.a.len();
        self.e(0)?;
        let w = width(size);
        if reverse {
            self.e(a64::clz(w, T2, v))?;
            let top = if size == 8 { 63 } else { 31 };
            self.e(a64::movz(W::X64, T3, top, 0))?;
            self.e(a64::sub_reg(W::X64, T2, T3, T2))?;
        } else {
            self.e(a64::rbit(w, T2, v))?;
            self.e(a64::clz(w, T2, T2))?;
        }
        self.put(insn, Loc::Reg(insn.reg()), size, T2)?;
        // Every status flag clear: PF clear is an odd parity source.
        self.e(a64::msr_nzcv(XZR))?;
        self.e(a64::movz(W::X64, PF_SRC, 1, 0))?;
        self.e(a64::movz(W::X64, AF_SRC, 1, 0))?;
        let end = self.a.len();
        self.e(0)?;
        let z = self.a.len();
        self.a.patch(zero, a64::cbz(w, v, (z - zero) as i32));
        self.e(a64::mrs_nzcv(T3))?;
        let zf = a64::logical_imm(W::X64, regs::Z).ok_or(Unsupported)?;
        self.e(a64::orr_imm(W::X64, T3, T3, zf))?;
        self.e(a64::msr_nzcv(T3))?;
        let done = self.a.len();
        self.a.patch(end, a64::b((done - end) as i32));
        Ok(())
    }

    /// A LOCKed instruction (or XCHG with memory, always locked) as one
    /// atomic memory operation of FEAT_LSE with acquire and release
    /// semantics, which orders it with every access before and after as
    /// x86's locked operations are. The atomic is the instruction's only
    /// access and comes before any change to the guest's state (a fault
    /// leaves nothing done); the flags are computed after it from the
    /// old value it returns. LOCK on another instruction (#UD), on ADC,
    /// SBB, NEG, BTS/BTR/BTC and CMPXCHG8B is the interpreter's.
    fn locked(&mut self, insn: &Insn, next: u64) -> Tr0 {
        if !self.opt.lse || insn.mem.is_none() {
            return Err(Unsupported);
        }
        let op = insn.op;
        let size = insn.osize();
        match insn.map {
            Map::Primary => match op {
                0x00..=0x3f if op & 7 < 2 => {
                    let size = if op & 1 == 0 { 1 } else { size };
                    let dst = self.rm(insn, next)?;
                    self.locked_alu(insn, Alu::from(op >> 3), size, dst, Src::Reg(insn.reg()))
                }
                0x80 | 0x81 | 0x83 => {
                    let size = if op == 0x80 { 1 } else { size };
                    let dst = self.rm(insn, next)?;
                    self.locked_alu(insn, Alu::from(insn.ext()), size, dst, Src::Imm(insn.imm))
                }
                0x86 | 0x87 => {
                    let size = if op == 0x86 { 1 } else { size };
                    self.rm(insn, next)?;
                    let v = self.get(insn, Loc::Reg(insn.reg()), size, T2)?;
                    self.e(a64::swpal(Size::of(size), v, T1, T0))?;
                    self.put(insn, Loc::Reg(insn.reg()), size, T1)
                }
                0xf6 | 0xf7 if insn.ext() == 2 => {
                    // NOT: an exclusive OR with all ones; no flags.
                    let size = if op == 0xf6 { 1 } else { size };
                    self.rm(insn, next)?;
                    self.a.mov_imm(T4, mask(size))?;
                    self.e(a64::ld_atomic_al(Size::of(size), AtomicOp::Eor, T4, T1, T0))
                }
                0xfe | 0xff if insn.ext() < 2 => {
                    let size = if op == 0xfe { 1 } else { size };
                    let dec = insn.ext() == 1;
                    self.rm(insn, next)?;
                    self.a.mov_imm(T4, if dec { u64::MAX } else { 1 })?;
                    self.e(a64::ld_atomic_al(Size::of(size), AtomicOp::Add, T4, T1, T0))?;
                    self.incdec(dec, size, T2, T1)
                }
                _ => Err(Unsupported),
            },
            Map::M0F => match op {
                0xb0 | 0xb1 => {
                    // CMPXCHG: CASAL compares with a copy of rax and
                    // returns the old value in it; the flags are CMP's
                    // of rax with it, and rax gets it where they differ
                    // (where they are equal rax is not written: a 32-bit
                    // operand leaves its upper half).
                    let size = if op == 0xb0 { 1 } else { size };
                    self.rm(insn, next)?;
                    let new = self.get(insn, Loc::Reg(insn.reg()), size, T2)?;
                    self.e(a64::mov_reg(W::X64, T1, gpr(0)))?;
                    self.e(a64::casal(Size::of(size), T1, new, T0))?;
                    // Unequal, x86 writes the old value back (a locked
                    // operation always writes): an atomic addition of 0
                    // faults where that write would.
                    self.e(a64::eor_reg(W::X64, T4, T1, gpr(0)))?;
                    if size < 8 {
                        self.e(a64::ubfx(W::X64, T4, T4, 0, 8 * u32::from(size)))?;
                    }
                    self.write_back_unless_zero(Size::of(size), T4)?;
                    let rax = self.get(insn, Loc::Reg(0), size, T2)?;
                    self.arith(Alu::Cmp, size, RESULT, rax, T1)?;
                    let skip = self.a.len();
                    self.e(0)?;
                    self.put(insn, Loc::Reg(0), size, T1)?;
                    let end = self.a.len();
                    self.a.patch(skip, a64::b_cond(Cond::Eq, (end - skip) as i32));
                    Ok(())
                }
                0xc0 | 0xc1 => {
                    // XADD: the register gets the old value, memory the
                    // sum; the flags are ADD's.
                    let size = if op == 0xc0 { 1 } else { size };
                    self.rm(insn, next)?;
                    let v = self.get(insn, Loc::Reg(insn.reg()), size, T2)?;
                    self.e(a64::ld_atomic_al(Size::of(size), AtomicOp::Add, v, T1, T0))?;
                    self.arith(Alu::Add, size, RESULT, T1, v)?;
                    self.put(insn, Loc::Reg(insn.reg()), size, T1)
                }
                0xc7 if insn.ext() == 1 && insn.rex_w() => self.cmpxchg16b(insn, next),
                _ => Err(Unsupported),
            },
            _ => Err(Unsupported),
        }
    }

    /// Unless `diff` is 0, an atomic addition of 0 to the `size` bytes at
    /// [T0]: the write x86's failed compare-exchange makes, which CAS
    /// does not (a fault there, before anything of the guest's changed,
    /// gives the instruction to the interpreter, as every fault does).
    fn write_back_unless_zero(&mut self, size: Size, diff: R) -> Tr0 {
        let at = self.a.len();
        self.e(0)?;
        self.e(a64::ld_atomic_al(size, AtomicOp::Add, XZR, SCRATCH, T0))?;
        let end = self.a.len();
        self.a.patch(at, a64::cbz(W::X64, diff, (end - at) as i32));
        Ok(())
    }

    /// A LOCKed ALU operation with a memory destination: ADD, SUB (an
    /// addition of the negation), AND (a clear of the complement), OR,
    /// XOR.
    fn locked_alu(&mut self, insn: &Insn, op: Alu, size: u8, dst: Loc, src: Src) -> Tr0 {
        if !matches!(dst, Loc::Mem) {
            return Err(Unsupported);
        }
        let b = self.src(insn, src, size)?;
        let (atomic, operand) = match op {
            Alu::Add => (AtomicOp::Add, b),
            Alu::Sub => {
                self.e(a64::sub_reg(W::X64, T4, XZR, b))?;
                (AtomicOp::Add, T4)
            }
            Alu::And => {
                self.e(a64::mvn(W::X64, T4, b))?;
                (AtomicOp::Clr, T4)
            }
            Alu::Or => (AtomicOp::Set, b),
            Alu::Xor => (AtomicOp::Eor, b),
            // ADC, SBB (their carry in), CMP (#UD).
            _ => return Err(Unsupported),
        };
        self.e(a64::ld_atomic_al(Size::of(size), atomic, operand, T1, T0))?;
        if op.logic() {
            self.value(op, size, T4, T1, b)?;
            self.logic_flags(size, T4)
        } else {
            self.arith(op, size, RESULT, T1, b)
        }
    }

    /// LOCK CMPXCHG16B: CASPAL of rcx:rbx with rdx:rax, the pairs in
    /// even registers (rdx:rax copied to x25:x24, rcx:rbx to x17:x16,
    /// free inside a block); ZF alone says whether they were equal, and
    /// rdx:rax get the old value where they were not. An address not
    /// 16-byte aligned faults for alignment, and the interpreter raises
    /// x86's #GP.
    fn cmpxchg16b(&mut self, insn: &Insn, next: u64) -> Tr0 {
        const LO: R = T2;
        const HI: R = T3;
        self.rm(insn, next)?;
        self.e(a64::mov_reg(W::X64, LO, gpr(0)))?;
        self.e(a64::mov_reg(W::X64, HI, gpr(2)))?;
        self.e(a64::mov_reg(W::X64, RIP, gpr(3)))?;
        self.e(a64::mov_reg(W::X64, SCRATCH, gpr(1)))?;
        self.e(a64::caspal(LO, RIP, T0))?;
        self.e(a64::eor_reg(W::X64, RIP, LO, gpr(0)))?;
        self.e(a64::eor_reg(W::X64, SCRATCH, HI, gpr(2)))?;
        self.e(a64::orr_reg(W::X64, RIP, RIP, SCRATCH))?;
        self.write_back_unless_zero(Size::D, RIP)?;
        self.e(a64::mrs_nzcv(T4))?;
        self.e(a64::subs_imm(W::X64, XZR, RIP, 0))?;
        self.e(a64::cset(W::X64, SCRATCH, Cond::Eq))?;
        self.e(a64::bfi(W::X64, T4, SCRATCH, 30, 1))?;
        self.e(a64::msr_nzcv(T4))?;
        self.e(a64::csel(W::X64, gpr(0), gpr(0), LO, Cond::Eq))?;
        self.e(a64::csel(W::X64, gpr(2), gpr(2), HI, Cond::Eq))
    }

    // ---- SSE: moves and integer lanes ----------------------------------

    /// An SSE instruction of the 0F map (`is_sse`): XMM i is V i (V16
    /// the scratch). Moves, the logical operations, PADD/PSUB of every
    /// lane size, PCMPEQB/W/D: exact on NEON. Anything else (the
    /// floating-point arithmetic and conversions, MXCSR's business) is
    /// the interpreter's.
    fn sse(&mut self, insn: &Insn, next: u64) -> Tr0 {
        // The mandatory prefix: F2/F3 (the last one) over 66 (the
        // interpreter's `column`).
        let col = match insn.rep {
            0xf3 => Col::F3,
            0xf2 => Col::F2,
            _ if insn.pfx & decode::OPSIZE != 0 => Col::P66,
            _ => Col::None,
        };
        let d = xmm(insn.reg());
        let ps = matches!(col, Col::None | Col::P66);
        match (insn.op, col) {
            (0x10 | 0x28, _) if ps => self.v_src(insn, next, insn.op == 0x28, d),
            (0x11 | 0x29, _) if ps => self.v_dst(insn, next, insn.op == 0x29, d),
            (0x6f, Col::P66 | Col::F3) => self.v_src(insn, next, col == Col::P66, d),
            (0x7f, Col::P66 | Col::F3) => self.v_dst(insn, next, col == Col::P66, d),
            // MOVSS, MOVSD: a load zeroes the rest, a register move keeps it.
            (0x10, Col::F3 | Col::F2) => {
                let bytes = if col == Col::F3 { 4 } else { 8 };
                if insn.mem.is_some() {
                    self.v_load_low(insn, next, bytes, d)
                } else {
                    self.e(a64::ins_low(u32::from(bytes), d, xmm(insn.rm())))
                }
            }
            (0x11, Col::F3 | Col::F2) => {
                let bytes = if col == Col::F3 { 4 } else { 8 };
                if insn.mem.is_some() {
                    self.v_store_low(insn, next, bytes, d)
                } else {
                    self.e(a64::ins_low(u32::from(bytes), xmm(insn.rm()), d))
                }
            }
            // MOVQ xmm, xmm/m64 and MOVQ xmm/m64, xmm: the upper half
            // zeroed in a register destination.
            (0x7e, Col::F3) => {
                if insn.mem.is_some() {
                    self.v_load_low(insn, next, 8, d)
                } else {
                    self.e(a64::fmov_d(d, xmm(insn.rm())))
                }
            }
            // MOVLPS/MOVLPD m64, xmm: the low quadword stored (a
            // register operand is #UD, the interpreter's).
            (0x13, Col::None | Col::P66) if insn.mem.is_some() => {
                self.v_store_low(insn, next, 8, d)
            }
            (0xd6, Col::P66) => {
                if insn.mem.is_some() {
                    self.v_store_low(insn, next, 8, d)
                } else {
                    self.e(a64::fmov_d(xmm(insn.rm()), d))
                }
            }
            // MOVD/MOVQ xmm, r/m and r/m, xmm.
            (0x6e, Col::P66) => {
                let bytes = if insn.rex_w() { 8 } else { 4 };
                if insn.mem.is_some() {
                    self.v_load_low(insn, next, bytes, d)
                } else {
                    self.e(a64::fmov_to_v(u32::from(bytes), d, gpr(insn.rm())))
                }
            }
            (0x7e, Col::P66) => {
                let bytes = if insn.rex_w() { 8 } else { 4 };
                if insn.mem.is_some() {
                    self.v_store_low(insn, next, bytes, d)
                } else {
                    self.e(a64::fmov_from_v(u32::from(bytes), T1, d))?;
                    self.put(insn, Loc::Reg(insn.rm()), bytes, T1)
                }
            }
            // ANDPS, ANDNPS, ORPS, XORPS (and PD); PAND, PANDN, POR, PXOR.
            (0x54..=0x57, _) if ps => {
                let b = self.v_operand(insn, next)?;
                self.v_logic(insn.op - 0x54, d, b)
            }
            (0xdb | 0xdf | 0xeb | 0xef, Col::P66) => {
                let b = self.v_operand(insn, next)?;
                let k = match insn.op {
                    0xdb => 0,
                    0xdf => 1,
                    0xeb => 2,
                    _ => 3,
                };
                self.v_logic(k, d, b)
            }
            // PADDB/W/D/Q, PSUBB/W/D/Q, PCMPEQB/W/D.
            (0xfc..=0xfe | 0xd4 | 0xf8..=0xfb | 0x74..=0x76, Col::P66) => {
                let (op, size) = match insn.op {
                    0xd4 => (VArith::Add, Size::D),
                    0xfc..=0xfe => (VArith::Add, lane(insn.op - 0xfc)),
                    0xf8..=0xfb => (VArith::Sub, lane(insn.op - 0xf8)),
                    _ => (VArith::Cmeq, lane(insn.op - 0x74)),
                };
                let b = self.v_operand(insn, next)?;
                self.e(a64::varith(op, size, d, d, b))
            }
            // PMULUDQ: the low dwords of each quadword multiplied into
            // it, unsigned (XTN gathers lanes 0 and 2, UMULL widens).
            (0xf4, Col::P66) => {
                let b = self.v_operand(insn, next)?;
                self.e(a64::xtn_2s(VR, b))?;
                self.e(a64::xtn_2s(VT, d))?;
                self.e(a64::umull_2d(d, VT, VR))
            }
            // PCMPGTB/W/D: signed lanes.
            (0x64..=0x66, Col::P66) => {
                let b = self.v_operand(insn, next)?;
                self.e(a64::varith(VArith::Cmgt, lane(insn.op - 0x64), d, d, b))
            }
            // PUNPCKLBW/WD/DQ/QDQ, PUNPCKHBW/WD/DQ/QDQ: the low (high)
            // lanes of d and b interleaved, d's first.
            (0x60..=0x62 | 0x68..=0x6a | 0x6c | 0x6d, Col::P66) => {
                let (high, size) = match insn.op {
                    0x6c => (false, Size::D),
                    0x6d => (true, Size::D),
                    op => (op >= 0x68, lane(op & 3)),
                };
                let b = self.v_operand(insn, next)?;
                self.e(a64::zip(high, size, d, d, b))
            }
            // PACKSSWB, PACKUSWB, PACKSSDW: d's lanes saturated into the
            // low half, b's into the high. The saturation is the
            // instruction's, so FPSR (QC) is put back as it was.
            (0x63 | 0x67 | 0x6b, Col::P66) => {
                let b = self.v_operand(insn, next)?;
                let (op, size) = match insn.op {
                    0x63 => (Narrow::Sqxtn, Size::B),
                    0x67 => (Narrow::Sqxtun, Size::B),
                    _ => (Narrow::Sqxtn, Size::H),
                };
                self.e(a64::mrs_fpsr(SCRATCH))?;
                self.e(a64::narrow(op, false, size, VR, d))?;
                self.e(a64::narrow(op, true, size, VR, b))?;
                self.e(a64::msr_fpsr(SCRATCH))?;
                self.e(a64::vlogic(VLogic::Orr, d, VR, VR))
            }
            // PSHUFD, PSHUFHW (F3), PSHUFLW (F2): lanes of b chosen by
            // the immediate's two-bit fields.
            (0x70, Col::P66 | Col::F3 | Col::F2) => {
                let b = self.v_operand(insn, next)?;
                let sel = |k: u32| ((insn.imm >> (2 * k)) & 3) as u32;
                let (size, first) = match col {
                    Col::P66 => (Size::S, 0),
                    Col::F3 => (Size::H, 4),
                    _ => (Size::H, 0),
                };
                self.e(a64::vlogic(VLogic::Orr, VR, b, b))?;
                for k in 0..4 {
                    if sel(k) != k {
                        self.e(a64::ins_elem(size, VR, first + k, b, first + sel(k)))?;
                    }
                }
                self.e(a64::vlogic(VLogic::Orr, d, VR, VR))
            }
            // PSRLW/D/Q, PSRAW/D, PSLLW/D/Q by an immediate, PSRLDQ and
            // PSLLDQ (bytes): an XMM register only.
            (0x71..=0x73, Col::P66) if insn.mem.is_none() => {
                self.v_shift_imm(insn.op, insn.ext(), xmm(insn.rm()), (insn.imm & 0xff) as u32)
            }
            // PMOVMSKB r32/64, xmm: each byte's top bit.
            (0xd7, Col::P66) if insn.mem.is_none() => self.pmovmskb(insn),
            // MOVMSKPS, MOVMSKPD r32/64, xmm: each lane's sign bit.
            (0x50, Col::None | Col::P66) if insn.mem.is_none() => {
                self.movmsk(insn, col == Col::P66)
            }
            _ => self.sse_fp(insn, next, col),
        }
    }

    // ---- SSE floating point ------------------------------------------------
    //
    // On the processor's arithmetic (`regs::fp`): each instruction computes
    // into V17 (or a temporary), then FPSR is checked; anything but IXC
    // there and it falls back to the interpreter (`fp_check`) before any
    // of the guest's state is written.

    fn sse_fp(&mut self, insn: &Insn, next: u64, col: Col) -> Tr0 {
        if !self.opt.fp {
            return Err(Unsupported);
        }
        let d = xmm(insn.reg());
        let packed = matches!(col, Col::None | Col::P66);
        let f = if matches!(col, Col::None | Col::F3) { Fp::S } else { Fp::D };
        let bytes = if f == Fp::S { 4 } else { 8 };
        match (insn.op, col) {
            // SQRT, ADD, MUL, SUB, MIN, DIV, MAX: PS, PD, SS, SD.
            (0x51 | 0x58 | 0x59 | 0x5c..=0x5f, _) => {
                let b = self.fp_operand(insn, next, packed, bytes)?;
                self.fp_begin()?;
                let arith = |op| {
                    if packed {
                        a64::vfarith(op, f, VR, d, b)
                    } else {
                        a64::farith(op, f, VR, d, b)
                    }
                };
                let cm = |op, n, m| {
                    if packed { a64::vfcm(op, f, VR, n, m) } else { a64::fcm(op, f, VR, n, m) }
                };
                match insn.op {
                    0x51 => {
                        self.e(if packed { a64::vfsqrt(f, VR, b) } else { a64::fsqrt(f, VR, b) })?
                    }
                    0x58 => self.e(arith(FArith::Add))?,
                    0x59 => self.e(arith(FArith::Mul))?,
                    0x5c => self.e(arith(FArith::Sub))?,
                    0x5e => self.e(arith(FArith::Div))?,
                    // MIN: d < b ? d : b; MAX: d > b ? d : b (b where
                    // they are equal, zeros of either sign included; a
                    // NaN signals with GT and falls back).
                    op => {
                        self.e(if op == 0x5d { cm(FCmp::Gt, b, d) } else { cm(FCmp::Gt, d, b) })?;
                        self.e(a64::bsl(VR, d, b))?;
                    }
                }
                self.fp_check(None)?;
                self.fp_result(packed, bytes, d)
            }
            // CMPPS/PD/SS/SD: EQ, LT, LE, UNORD, NEQ, NLT, NLE, ORD. EQ,
            // NEQ, UNORD and ORD signal on an SNaN only (FCMEQ), the
            // others on any NaN (FCMGT, FCMGE).
            (0xc2, _) => {
                let b = self.fp_operand(insn, next, packed, bytes)?;
                let pred = insn.imm & 7;
                let cm = |op, r, n, m| {
                    if packed { a64::vfcm(op, f, r, n, m) } else { a64::fcm(op, f, r, n, m) }
                };
                self.fp_begin()?;
                match pred & 3 {
                    0 => self.e(cm(FCmp::Eq, VR, d, b))?,
                    1 => self.e(cm(FCmp::Gt, VR, b, d))?,
                    2 => self.e(cm(FCmp::Ge, VR, b, d))?,
                    _ => {
                        self.e(cm(FCmp::Eq, VR, d, d))?;
                        self.e(cm(FCmp::Eq, VR2, b, b))?;
                        self.e(a64::vlogic(VLogic::And, VR, VR, VR2))?;
                    }
                }
                if matches!(pred, 3..=6) {
                    self.e(a64::vnot(VR, VR))?;
                }
                self.fp_check(None)?;
                self.fp_result(packed, bytes, d)
            }
            // UCOMISS/UCOMISD, COMISS/COMISD: ZF, PF, CF (unordered 111,
            // less 001, equal 100, greater 000), OF, SF and AF cleared.
            // FCMP signals on an SNaN, FCMPE on any NaN, as UCOMIS and
            // COMIS. FCMP writes NZCV before the check: the fallback puts
            // the guest's back.
            (0x2e | 0x2f, Col::None | Col::P66) => {
                let b = self.fp_operand(insn, next, false, bytes)?;
                self.e(a64::mrs_nzcv(T1))?;
                self.fp_begin()?;
                self.e(a64::fcmp(f, d, b, insn.op == 0x2f))?;
                self.fp_check(Some(T1))?;
                // CF: less or unordered (LT); ZF: equal or unordered.
                self.e(a64::cset(W::X64, T2, Cond::Lt))?;
                self.e(a64::cset(W::X64, T3, Cond::Eq))?;
                self.e(a64::csinc(W::X64, T3, T3, XZR, Cond::Vc))?;
                // PF from an odd byte (1) when ordered, an even one (0)
                // when not; AF 0.
                self.e(a64::cset(W::X64, PF_SRC, Cond::Vc))?;
                self.e(a64::mov_reg(W::X64, AF_SRC, PF_SRC))?;
                self.e(a64::lsl_imm(W::X64, T2, T2, 29))?;
                self.e(a64::orr_shifted(W::X64, T2, T2, T3, Shift::Lsl, 30))?;
                self.e(a64::msr_nzcv(T2))?;
                self.inv = false;
                Ok(())
            }
            // CVTSI2SS/SD xmm, r/m32/64.
            (0x2a, Col::F3 | Col::F2) => {
                let size = if insn.rex_w() { 8 } else { 4 };
                let src = match self.rm(insn, next)? {
                    Loc::Reg(r) => gpr(r),
                    Loc::Mem => {
                        self.load(size, T1, T0)?;
                        T1
                    }
                };
                self.fp_begin()?;
                self.e(a64::scvtf(width(size), f, VR, src))?;
                self.fp_check(None)?;
                self.fp_result(false, bytes, d)
            }
            // CVTTSS2SI/CVTSS2SI, CVTTSD2SI/CVTSD2SI r32/64, xmm/m: out of
            // range or a NaN is x86's integer indefinite with IE, which
            // FCVTZS's saturation (IOC) leaves to the interpreter.
            (0x2c | 0x2d, Col::F3 | Col::F2) => {
                let b = self.fp_operand(insn, next, false, bytes)?;
                let size = if insn.rex_w() { 8 } else { 4 };
                self.fp_begin()?;
                let src = if insn.op == 0x2d {
                    // MXCSR's rounding: to an integral value first (IXC
                    // if inexact), then exact.
                    self.e(a64::frintx(f, VR, b))?;
                    VR
                } else {
                    b
                };
                self.e(a64::fcvtzs(width(size), f, T1, src))?;
                self.fp_check(None)?;
                self.e(a64::mov_reg(width(size), gpr(insn.reg()), T1))
            }
            // CVTPS2PD (m64), CVTPD2PS (the upper half zeroed), CVTSS2SD,
            // CVTSD2SS.
            (0x5a, _) => {
                let (b, to) = match col {
                    Col::None => (self.fp_operand(insn, next, false, 8)?, Fp::D),
                    Col::P66 => (self.fp_operand(insn, next, true, 16)?, Fp::S),
                    Col::F3 => (self.fp_operand(insn, next, false, 4)?, Fp::D),
                    Col::F2 => (self.fp_operand(insn, next, false, 8)?, Fp::S),
                };
                self.fp_begin()?;
                self.e(match col {
                    Col::None => a64::fcvtl(VR, b),
                    Col::P66 => a64::fcvtn(VR, b),
                    _ => a64::fcvt(to, f, VR, b),
                })?;
                self.fp_check(None)?;
                self.fp_result(packed, if to == Fp::S { 4 } else { 8 }, d)
            }
            // CVTDQ2PS, CVTPS2DQ, CVTTPS2DQ.
            (0x5b, Col::None | Col::P66 | Col::F3) => {
                let b = self.fp_operand(insn, next, true, 16)?;
                self.fp_begin()?;
                match col {
                    Col::None => self.e(a64::vscvtf(Fp::S, VR, b))?,
                    Col::P66 => {
                        self.e(a64::vfrintx(Fp::S, VR, b))?;
                        self.e(a64::vfcvtzs(Fp::S, VR, VR))?;
                    }
                    _ => self.e(a64::vfcvtzs(Fp::S, VR, b))?,
                }
                self.fp_check(None)?;
                self.fp_result(true, 16, d)
            }
            // CVTDQ2PD (m64; exact: nothing to check).
            (0xe6, Col::F3) => {
                let b = self.fp_operand(insn, next, false, 8)?;
                self.e(a64::sxtl(VR, b))?;
                self.e(a64::vscvtf(Fp::D, VR, VR))?;
                self.fp_result(true, 16, d)
            }
            // CVTTPD2DQ, CVTPD2DQ: the upper half zeroed; a lane out of
            // int32's range saturates in SQXTN (QC: the interpreter's).
            (0xe6, Col::P66 | Col::F2) => {
                let b = self.fp_operand(insn, next, true, 16)?;
                self.fp_begin()?;
                if col == Col::F2 {
                    self.e(a64::vfrintx(Fp::D, VR, b))?;
                    self.e(a64::vfcvtzs(Fp::D, VR, VR))?;
                } else {
                    self.e(a64::vfcvtzs(Fp::D, VR, b))?;
                }
                self.e(a64::sqxtn(VR, VR))?;
                self.fp_check(None)?;
                self.fp_result(true, 16, d)
            }
            _ => Err(Unsupported),
        }
    }

    /// A floating-point source operand: the r/m register, or memory in
    /// V16 (`packed`: 16 bytes, aligned; else `bytes`, the rest zeroed).
    fn fp_operand(
        &mut self,
        insn: &Insn,
        next: u64,
        packed: bool,
        bytes: u8,
    ) -> Result<R, Unsupported> {
        if insn.mem.is_none() {
            return Ok(xmm(insn.rm()));
        }
        if packed {
            return self.v_operand(insn, next);
        }
        self.v_load_low(insn, next, bytes, VT)?;
        Ok(VT)
    }

    /// FPSR before the instruction, in x17 (what a fallback restores).
    fn fp_begin(&mut self) -> Tr0 {
        self.e(a64::mrs_fpsr(SCRATCH))
    }

    /// Falls back unless FPSR holds nothing but IXC (`regs::fp`): FPSR
    /// (and NZCV from `nzcv`, if the instruction wrote it) as before,
    /// then the `FALLBACK` exit, whose point is this instruction's. No
    /// guest state has changed by then.
    fn fp_check(&mut self, nzcv: Option<R>) -> Tr0 {
        let mask = a64::logical_imm(W::X64, regs::fp::FALLS_BACK).ok_or(Unsupported)?;
        self.e(a64::mrs_fpsr(RIP))?;
        self.e(a64::and_imm(W::X64, RIP, RIP, mask))?;
        // Past the fallback: its words and the svc.
        let skip = if nzcv.is_some() { 4 } else { 3 };
        self.e(a64::cbz(W::X64, RIP, skip))?;
        if let Some(r) = nzcv {
            self.e(a64::msr_nzcv(r))?;
        }
        self.e(a64::msr_fpsr(SCRATCH))?;
        self.e(a64::svc(exit::FALLBACK))
    }

    /// The result in V17 written to `d`: whole (`packed`), or its low
    /// `bytes` with the rest of `d` kept.
    fn fp_result(&mut self, packed: bool, bytes: u8, d: R) -> Tr0 {
        if packed {
            self.e(a64::vlogic(VLogic::Orr, d, VR, VR))
        } else {
            self.e(a64::ins_low(u32::from(bytes), d, VR))
        }
    }

    /// A shift of XMM register `r` by `count` (groups 12-14: 71 words, 72
    /// doublewords, 73 quadwords and, /3 and /7, the whole register by
    /// bytes): a logical shift by the lane's bits or more is 0, an
    /// arithmetic one fills with the sign (the interpreter's
    /// `shift_lanes`). Other /digits are the interpreter's (#UD).
    fn v_shift_imm(&mut self, op: u8, digit: u8, r: R, count: u32) -> Tr0 {
        let size = match op {
            0x71 => Size::H,
            0x72 => Size::S,
            _ => Size::D,
        };
        let bits = 8u32 << (size as u32);
        let zero = a64::vlogic(VLogic::Eor, r, r, r);
        match (op, digit) {
            (0x73, 3 | 7) => {
                // PSRLDQ: bytes `count..16`, zeros after; PSLLDQ: zeros,
                // then bytes `0..16 - count`.
                if count == 0 {
                    return Ok(());
                }
                if count >= 16 {
                    return self.e(zero);
                }
                self.e(a64::vlogic(VLogic::Eor, VR, VR, VR))?;
                self.e(if digit == 3 {
                    a64::ext(r, r, VR, count)
                } else {
                    a64::ext(r, VR, r, 16 - count)
                })
            }
            (0x71 | 0x72, 4) => {
                if count == 0 {
                    return Ok(());
                }
                self.e(a64::vshift(VShift::Sshr, size, r, r, count.min(bits)))
            }
            (_, 2 | 6) => {
                if count == 0 {
                    return Ok(());
                }
                if count >= bits {
                    return self.e(zero);
                }
                let op = if digit == 2 { VShift::Ushr } else { VShift::Shl };
                self.e(a64::vshift(op, size, r, r, count))
            }
            _ => Err(Unsupported),
        }
    }

    /// PMOVMSKB: the top bit of each byte of the XMM register, byte k's in
    /// bit k, the destination written whole. Each half in a general
    /// register: its bytes' top bits moved to bit 0 of each byte, then a
    /// multiplication gathers them into the top byte (byte k's bit lands at
    /// 56 + k; no two partial products meet below it, so no carry).
    fn pmovmskb(&mut self, insn: &Insn) -> Tr0 {
        let v = xmm(insn.rm());
        let ones = a64::logical_imm(W::X64, 0x0101_0101_0101_0101).ok_or(Unsupported)?;
        self.e(a64::fmov_from_v(8, T1, v))?;
        self.e(a64::umov_d(T2, v, 1))?;
        self.a.mov_imm(T3, 0x0102_0408_1020_4080)?;
        for t in [T1, T2] {
            self.e(a64::lsr_imm(W::X64, t, t, 7))?;
            self.e(a64::and_imm(W::X64, t, t, ones))?;
            self.e(a64::mul(W::X64, t, t, T3))?;
            self.e(a64::lsr_imm(W::X64, t, t, 56))?;
        }
        self.e(a64::orr_shifted(W::X64, gpr(insn.reg()), T1, T2, Shift::Lsl, 8))
    }

    /// MOVMSKPS (`pd` false: the four dwords' sign bits) and MOVMSKPD
    /// (the two qwords'), zero-extended into the register.
    fn movmsk(&mut self, insn: &Insn, pd: bool) -> Tr0 {
        let v = xmm(insn.rm());
        let d = gpr(insn.reg());
        self.e(a64::fmov_from_v(8, T1, v))?;
        self.e(a64::umov_d(T2, v, 1))?;
        if pd {
            self.e(a64::lsr_imm(W::X64, T1, T1, 63))?;
            self.e(a64::lsr_imm(W::X64, T2, T2, 63))?;
            return self.e(a64::orr_shifted(W::X64, d, T1, T2, Shift::Lsl, 1));
        }
        self.e(a64::ubfx(W::X64, T3, T1, 31, 1))?;
        self.e(a64::lsr_imm(W::X64, T1, T1, 63))?;
        self.e(a64::orr_shifted(W::X64, T3, T3, T1, Shift::Lsl, 1))?;
        self.e(a64::ubfx(W::X64, T1, T2, 31, 1))?;
        self.e(a64::orr_shifted(W::X64, T3, T3, T1, Shift::Lsl, 2))?;
        self.e(a64::lsr_imm(W::X64, T2, T2, 63))?;
        self.e(a64::orr_shifted(W::X64, d, T3, T2, Shift::Lsl, 3))
    }

    /// AND, ANDN (`d` = NOT `d` AND `b`), OR, XOR of `d` with `b`.
    fn v_logic(&mut self, k: u8, d: R, b: R) -> Tr0 {
        self.e(match k {
            0 => a64::vlogic(VLogic::And, d, d, b),
            1 => a64::vlogic(VLogic::Bic, d, b, d),
            2 => a64::vlogic(VLogic::Orr, d, d, b),
            _ => a64::vlogic(VLogic::Eor, d, d, b),
        })
    }

    /// The second operand of a lane operation: its register, or the
    /// 16-byte aligned memory loaded into V16 (legacy SSE's m128 must
    /// be aligned).
    fn v_operand(&mut self, insn: &Insn, next: u64) -> Result<R, Unsupported> {
        if insn.mem.is_none() {
            return Ok(xmm(insn.rm()));
        }
        self.v_src(insn, next, true, VT)?;
        Ok(VT)
    }

    /// `d` = the r/m operand's 128 bits (`aligned`: #GP unless on 16).
    fn v_src(&mut self, insn: &Insn, next: u64, aligned: bool, d: R) -> Tr0 {
        if insn.mem.is_none() {
            return self.e(a64::vlogic(VLogic::Orr, d, xmm(insn.rm()), xmm(insn.rm())));
        }
        self.rm(insn, next)?;
        if aligned {
            self.misaligned_faults(15)?;
        } else {
            self.wrap_falls_back(T0, 16)?;
        }
        // LDR Q is not ordered: the barrier keeps later loads and stores
        // after it, as an acquire would.
        self.e(a64::ldr_v(16, d, T0))?;
        self.e(a64::DMB_ISHLD)
    }

    /// The r/m operand = `s`'s 128 bits.
    fn v_dst(&mut self, insn: &Insn, next: u64, aligned: bool, s: R) -> Tr0 {
        if insn.mem.is_none() {
            return self.e(a64::vlogic(VLogic::Orr, xmm(insn.rm()), s, s));
        }
        self.rm(insn, next)?;
        if aligned {
            self.misaligned_faults(15)?;
        } else {
            self.page_crossing_faults(16)?;
        }
        // STR Q is not ordered: the barrier keeps it after every earlier
        // access, as a release would.
        self.e(a64::DMB_ISH)?;
        self.e(a64::str_v(16, s, T0))
    }

    /// `d` = `bytes` (4 or 8) loaded from the r/m operand, the rest of it
    /// zeroed: an ordered load into a general register, then FMOV.
    fn v_load_low(&mut self, insn: &Insn, next: u64, bytes: u8, d: R) -> Tr0 {
        self.rm(insn, next)?;
        self.load(bytes, T1, T0)?;
        self.e(a64::fmov_to_v(u32::from(bytes), d, T1))
    }

    /// The low `bytes` (4 or 8) of `s` stored to the r/m operand (STLR).
    fn v_store_low(&mut self, insn: &Insn, next: u64, bytes: u8, s: R) -> Tr0 {
        self.rm(insn, next)?;
        self.e(a64::fmov_from_v(u32::from(bytes), T1, s))?;
        self.store(bytes, T1, T0)
    }

    /// Faults (at an address in the null page) unless T0 & `mask` is 0:
    /// the interpreter then runs the instruction and raises x86's #GP.
    /// No flags change.
    fn misaligned_faults(&mut self, mask: u64) -> Tr0 {
        let m = a64::logical_imm(W::X64, mask).ok_or(Unsupported)?;
        self.e(a64::and_imm(W::X64, SCRATCH, T0, m))?;
        self.e(a64::cbz(W::X64, SCRATCH, 2))?;
        self.e(a64::ldr(Size::B, SCRATCH, SCRATCH, 0))
    }

    /// Faults (at address 1) where a store of `bytes` at T0 would cross a
    /// page: a processor may write the first part of a plain store before
    /// the second faults, where x86 writes nothing; the interpreter makes
    /// such a store whole or not at all.
    fn page_crossing_faults(&mut self, bytes: u32) -> Tr0 {
        self.e(a64::add_imm(W::X64, SCRATCH, T0, bytes - 1))?;
        self.e(a64::eor_reg(W::X64, SCRATCH, SCRATCH, T0))?;
        self.e(a64::tbz(SCRATCH, 12, 3))?;
        self.e(a64::movz(W::X64, SCRATCH, 1, 0))?;
        self.e(a64::ldr(Size::B, SCRATCH, SCRATCH, 0))
    }

    /// In 32-bit code, exit FALLBACK where a plain access of `bytes` at
    /// `addr` (an address below 4 GiB, zero-extended) would run past 4
    /// GiB: the interpreter makes it wrap to address 0, as the processor
    /// does (ARCHITECTURE "The x64 JIT on ARM64", "32-bit code"). Only
    /// plain accesses need it: an ordered access or an atomic that runs
    /// past 4 GiB crosses a 16-byte boundary, an alignment fault (Arm
    /// ARM, with FEAT_LSE2 or without), which the interpreter runs the
    /// same way; an unaligned 16-byte store has `page_crossing_faults`.
    /// No flags change.
    fn wrap_falls_back(&mut self, addr: R, bytes: u32) -> Tr0 {
        if !self.opt.m32 || bytes < 2 {
            return Ok(());
        }
        self.e(a64::add_imm(W::X64, SCRATCH, addr, bytes - 1))?;
        self.e(a64::tbz(SCRATCH, 32, 2))?;
        self.e(a64::svc(exit::FALLBACK))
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
                    // The value from x86's CF read into a register (the
                    // flags and their polarity untouched until after the
                    // store), then the flags as a register's ADC/SBB.
                    let w = width(size);
                    self.cond_value(2, T3)?;
                    if matches!(op, Alu::Adc) {
                        self.e(a64::add_reg(w, T4, a, b))?;
                        self.e(a64::add_reg(w, T4, T4, T3))?;
                    } else {
                        self.e(a64::sub_reg(w, T4, a, b))?;
                        self.e(a64::sub_reg(w, T4, T4, T3))?;
                    }
                    self.put(insn, dst, size, T4)?;
                    return self.arith(op, size, RESULT, a, b);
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

/// The SSE opcodes of the 0F map `Translator::sse` takes (the rest of
/// it leaves them to the interpreter).
fn is_sse(op: u8) -> bool {
    matches!(
        op,
        0x10 | 0x11
            | 0x13
            | 0x28..=0x2a
            | 0x50
            | 0x2c..=0x2f
            | 0x51
            | 0x54..=0x59
            | 0x5a..=0x5f
            | 0x60..=0x6f
            | 0x70..=0x73
            | 0x74..=0x76
            | 0x7e
            | 0x7f
            | 0xc2
            | 0xd4
            | 0xf4
            | 0xd6
            | 0xd7
            | 0xdb
            | 0xdf
            | 0xe6
            | 0xeb
            | 0xef
            | 0xf8..=0xfe
    )
}

/// An SSE instruction's mandatory prefix (its column in the opcode
/// tables).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Col {
    None,
    P66,
    F3,
    F2,
}

/// XMM `n`'s register.
fn xmm(n: u8) -> R {
    R(n)
}

/// The SSE scratch register (a memory operand of a lane operation).
const VT: R = R(16);
/// A floating-point instruction's result before its check, and a second
/// temporary (CMP's ORD).
const VR: R = R(17);
const VR2: R = R(18);

/// The lane size of an SSE integer opcode's low two bits (B, W, D, Q).
fn lane(k: u8) -> Size {
    [Size::B, Size::H, Size::S, Size::D][usize::from(k & 3)]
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
