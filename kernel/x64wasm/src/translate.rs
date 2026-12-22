//! The translator: a region of x86-64 code (decoded by the
//! interpreter's decoder, `x64emu::decode`) into one WebAssembly module
//! of many blocks (ARCHITECTURE "The translator to WebAssembly",
//! modules). The module imports the kernel's shared memory and exports
//! `run(ctx, block) -> exit` (`crate::ctx`), plus its helpers `status`
//! and `mulhu` (exported for the tests).
//!
//! `run`'s shape: the registers and the flags record are loaded into
//! locals; a `loop` holds a `br_table` switch over the module's blocks
//! (block j's body is nested j + 2 deep, so it is emitted on its own as
//! soon as it is discovered, whatever the module's final size); a branch
//! to a block of the module sets the index and goes round the loop, the
//! registers staying in locals; any other exit sets the exit code and
//! rip, leaves the loop, and the epilogue stores the locals back.
//!
//! Rules every instruction's translation keeps (as kernel/x64jit's):
//! - Its memory accesses (each a TLB probe that may leave by a MEM exit)
//!   come before any change to the guest state (the register and flags
//!   locals): values are computed into temporaries, stored, then the
//!   registers and flags are set. An exit inside it therefore leaves the
//!   state before it, with rip at it.
//! - The flags are the interpreter's lazy record (`x64emu::flags::Flags`:
//!   operation, size, operands, result, carry, bits) kept in locals, so
//!   they come out exactly as the interpreter computes them, undefined
//!   ones included. A condition is computed straight from the operands
//!   when the block knows which operation set them (CMP then Jcc), else
//!   through `status`, the record's evaluation (flags.rs's `status`
//!   written in WebAssembly).
//! - What it cannot translate exactly is left to the interpreter: the
//!   block ends there with an INTERP exit; a case known only when it
//!   runs (a division by zero or one that overflows, a 64-bit dividend)
//!   leaves by INTERP from inside the instruction, before any change.

use alloc::vec::Vec;

use x64emu::decode::{self, Insn, Map, NONE, RIP, Seg};
use x64emu::exec::REP_CHUNK;
use x64emu::flags::{AF, CF, DF, OF, PF, SF, STATUS, USER_WRITABLE, ZF};

use crate::ctx::{self, MEM_WRITE, exit};
use crate::wasm::{self, Func, FuncDef, FuncType, Label, MemoryImport, Oom, Val};

/// Where the translator reads the guest's code: up to 15 bytes at `rip`
/// the program may execute (fewer before a page it may not).
pub trait Code {
    fn fetch(&mut self, rip: u64, buf: &mut [u8; 15]) -> usize;
}

/// What a module may hold.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// The most blocks in a module.
    pub max_blocks: u32,
    /// The most guest instructions in a block.
    pub max_insns: u32,
    /// Pages either side of the entry's page a block of the region may
    /// start in (a direct branch elsewhere leaves the module).
    pub span_pages: u64,
    /// The imported memory's declared maximum (64 KiB pages): at least
    /// the kernel's memory's maximum.
    pub memory_max_pages: u32,
    /// x86's ordering made by the code itself (a weakly-ordered host:
    /// ARCHITECTURE "The translator to WebAssembly", memory ordering): a
    /// naturally aligned access of 1, 2, 4 or 8 bytes is a WebAssembly
    /// atomic one (sequentially consistent), as the interpreter's are;
    /// else every access is a plain one, ordered by the host.
    pub ordered: bool,
    /// Each block that runs sets its bit in the context block's `RAN`
    /// word (a measurement: `x64wasm_blocks=on`; four instructions per
    /// block entered).
    pub blocks_run: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            max_blocks: 64,
            max_insns: 64,
            span_pages: 1,
            memory_max_pages: 65536,
            ordered: false,
            blocks_run: false,
        }
    }
}

/// The instruction a block left to the interpreter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop {
    pub bytes: [u8; 15],
    pub len: u8,
}

/// One block of a module: its index is its position in `Module::blocks`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockInfo {
    pub rip: u64,
    /// Guest instructions translated.
    pub insns: u32,
    /// Bytes they take (from `rip`).
    pub guest_len: u32,
    /// The instruction the block ends at for the interpreter, if any.
    pub stop: Option<Stop>,
}

/// A translated region.
pub struct Module {
    /// The module's binary.
    pub bytes: Vec<u8>,
    pub blocks: Vec<BlockInfo>,
    /// The guest pages its code came from (first and last, inclusive):
    /// a write to any of them drops the module.
    pub first_page: u64,
    pub last_page: u64,
}

impl Module {
    /// The block starting at `rip`, if the module has one.
    pub fn block_at(&self, rip: u64) -> Option<u32> {
        self.blocks.iter().position(|b| b.rip == rip).map(|k| k as u32)
    }
}

/// Why no module was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The entry's first instruction is the interpreter's (`len` 0: it
    /// did not decode, or its bytes could not be fetched).
    Interpret(Stop),
    /// No memory.
    Oom,
}

impl From<Oom> for Refused {
    fn from(_: Oom) -> Self {
        Refused::Oom
    }
}

// ---- the function's locals -------------------------------------------------

const CTX: u32 = 0;
const IDX: u32 = 1;
const fn reg(r: u8) -> u32 {
    2 + r as u32
}
const FA: u32 = 18;
const FB: u32 = 19;
const FRES: u32 = 20;
const FCARRY: u32 = 21;
const FBITS: u32 = 22;
const BUD: u32 = 23;
const T0: u32 = 24;
const T1: u32 = 25;
const T2: u32 = 26;
const T3: u32 = 27;
const T4: u32 = 28;
const T5: u32 = 29;
/// A LOCKed read-modify-write's value as loaded: what its
/// compare-and-exchange expects (`rmw_load`).
const LK: u32 = 30;
/// i32 temporaries (beside `translate::fp`'s use of them).
const J1: u32 = J0 + 1;
const VA: u32 = 32;
const FOP: u32 = 33;
const FSIZE: u32 = 34;
const EXIT: u32 = 35;
const H: u32 = 36;
const E: u32 = 37;
const TLBL: u32 = 38;
const H1: u32 = 39;
/// The stop word's address (`ctx::STOP_AT`).
const STOPA: u32 = 40;
/// The generation word's address and the generation the TLB is of
/// (`ctx::GEN_AT`, `ctx::GEN`).
const GENA: u32 = 41;
const GEN: u32 = 42;
/// XMM0-XMM15 (v128 locals, loaded and stored only where the module
/// uses them: `Tr::xmm_used`), then vector temporaries.
const XMM0: u32 = 43;
const V0: u32 = 59;
const V1: u32 = 60;
const V2: u32 = 61;
/// f64 temporaries (SSE's floating point, `translate::fp`), then i32 ones.
const D0: u32 = 67;
const J0: u32 = 73;
const RUN_LOCALS: [(u32, Val); 5] =
    [(31, Val::I64), (10, Val::I32), (24, Val::V128), (6, Val::F64), (4, Val::I32)];

const OUT: Label = Label::at(0);
const TOP: Label = Label::at(1);

/// The module's functions.
const F_RUN: u32 = 0;
const F_STATUS: u32 = 1;
const F_MULHU: u32 = 2;

/// Flags record operations (`ctx::op_code`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FOpK {
    Bits = 0,
    Add = 1,
    Adc = 2,
    Sub = 3,
    Sbb = 4,
    Logic = 5,
    Inc = 6,
    Dec = 7,
}

/// What the block knows of the flags record at this point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Known {
    /// Only its locals (the block's start, after a branch inside).
    Unknown,
    Op(FOpK, u8),
}

fn mask(size: u8) -> u64 {
    x64emu::flags::mask(size)
}

fn sign_bit(size: u8) -> u64 {
    x64emu::flags::sign(size)
}

/// Not translated (the block stops before it).
struct Unsup;

type T = Result<Flow, Unsup>;

/// How an instruction left the block.
enum Flow {
    /// The next instruction follows.
    Next,
    /// Control went elsewhere (a branch's exits are emitted).
    Ended,
}

/// Where an exit's rip comes from.
#[derive(Clone, Copy)]
enum Rip {
    Const(u64),
    Local(u32),
}

struct Tr<'a, C: Code> {
    code: &'a mut C,
    opts: Options,
    blocks: Vec<BlockInfo>,
    entry_page: u64,
    first_page: u64,
    last_page: u64,
    f: Func,
    /// The instruction being translated, the one after it.
    rip: u64,
    next: u64,
    /// The block's instructions retired before this one.
    k: u32,
    known: Known,
    /// The XMM registers the module's code reads or writes (bit r).
    xmm_used: u16,
    /// The instruction is atomic: LOCKed, or XCHG with memory.
    locked: bool,
    /// The compare-and-exchange loop `rmw_load` opened for it, which
    /// `write_rm` closes.
    lock_loop: Option<Label>,
}

mod fp;
mod sse;

/// Translates the region around `entry` into a module.
pub fn translate<C: Code>(code: &mut C, entry: u64, opts: Options) -> Result<Module, Refused> {
    let page = entry & !(ctx::PAGE - 1);
    let mut tr = Tr {
        code,
        opts,
        blocks: Vec::new(),
        entry_page: page,
        first_page: page,
        last_page: page,
        f: Func::new(),
        rip: entry,
        next: entry,
        k: 0,
        known: Known::Unknown,
        xmm_used: 0,
        locked: false,
        lock_loop: None,
    };
    tr.blocks.try_reserve(1).map_err(|_| Refused::Oom)?;
    tr.blocks.extend([BlockInfo { rip: entry, insns: 0, guest_len: 0, stop: None }]);
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    let mut j = 0;
    while j < tr.blocks.len() {
        let body = tr.block(j as u32)?;
        if j == 0 && tr.blocks[0].insns == 0 {
            let stop = tr.blocks[0].stop.unwrap_or(Stop { bytes: [0; 15], len: 0 });
            return Err(Refused::Interpret(stop));
        }
        bodies.try_reserve(1).map_err(|_| Refused::Oom)?;
        bodies.extend([body]);
        j += 1;
    }
    let run = tr.assemble(&bodies)?;
    let status = status_fn()?;
    let mulhu = mulhu_fn()?;
    let p_run = [Val::I32, Val::I32];
    let p_status = [Val::I32, Val::I32, Val::I64, Val::I64, Val::I64, Val::I64, Val::I64];
    let p_mulhu = [Val::I64, Val::I64];
    let types = [
        FuncType { params: &p_run, results: &[Val::I32] },
        FuncType { params: &p_status, results: &[Val::I64] },
        FuncType { params: &p_mulhu, results: &[Val::I64] },
    ];
    let funcs = [
        FuncDef { ty: 0, locals: &RUN_LOCALS, body: &run },
        FuncDef { ty: 1, locals: &STATUS_LOCALS, body: &status },
        FuncDef { ty: 2, locals: &MULHU_LOCALS, body: &mulhu },
    ];
    let memory = MemoryImport {
        module: "env",
        name: "memory",
        min: 0,
        max: tr.opts.memory_max_pages,
        shared: true,
    };
    let bytes = wasm::module(
        &types,
        Some(memory),
        &funcs,
        &[("run", F_RUN), ("status", F_STATUS), ("mulhu", F_MULHU)],
    )?;
    Ok(Module { bytes, blocks: tr.blocks, first_page: tr.first_page, last_page: tr.last_page })
}

impl<C: Code> Tr<'_, C> {
    // ---- the module's frame --------------------------------------------------

    /// `run`'s body: prologue, the switch, the bodies, the epilogue.
    fn assemble(&self, bodies: &[Vec<u8>]) -> Result<Vec<u8>, Oom> {
        let n = bodies.len() as u32;
        let mut f = Func::new();
        f.i32_const(exit::BAD);
        f.local_set(EXIT);
        for r in 0..16u8 {
            f.local_get(CTX);
            f.i64_load(ctx::GPR + 8 * u32::from(r));
            f.local_set(reg(r));
        }
        for (local, at) in [
            (FOP, ctx::F_OP),
            (FSIZE, ctx::F_SIZE),
            (TLBL, ctx::TLB),
            (STOPA, ctx::STOP_AT),
            (GENA, ctx::GEN_AT),
            (GEN, ctx::GEN),
        ] {
            f.local_get(CTX);
            f.i32_load(at);
            f.local_set(local);
        }
        for (local, at) in [
            (FA, ctx::F_A),
            (FB, ctx::F_B),
            (FRES, ctx::F_RES),
            (FCARRY, ctx::F_CARRY),
            (FBITS, ctx::F_BITS),
            (BUD, ctx::BUDGET),
        ] {
            f.local_get(CTX);
            f.i64_load(at);
            f.local_set(local);
        }
        for r in (0..16u32).filter(|r| self.xmm_used & (1 << r) != 0) {
            f.local_get(CTX);
            f.v128_load(ctx::XMM + 16 * r);
            f.local_set(XMM0 + r);
        }
        let out = f.block();
        let top = f.loop_();
        debug_assert!(out == OUT && top == TOP);
        for _ in 0..n {
            f.block();
        }
        // Block j's body follows the end of the block labelled j + 2.
        let mut targets: Vec<Label> = Vec::new();
        targets.try_reserve(bodies.len()).map_err(|_| Oom)?;
        targets.extend((0..n).map(|j| Label::at(j + 2)));
        f.local_get(IDX);
        f.br_table(&targets, OUT);
        // Bodies from the deepest (block n - 1) out to block 0.
        for j in (0..n).rev() {
            f.end();
            f.code.bytes(&bodies[j as usize]);
        }
        f.end(); // the loop
        f.end(); // OUT
        for r in 0..16u8 {
            f.local_get(CTX);
            f.local_get(reg(r));
            f.i64_store(ctx::GPR + 8 * u32::from(r));
        }
        for (local, at) in [(FOP, ctx::F_OP), (FSIZE, ctx::F_SIZE)] {
            f.local_get(CTX);
            f.local_get(local);
            f.i32_store(at);
        }
        for (local, at) in [
            (FA, ctx::F_A),
            (FB, ctx::F_B),
            (FRES, ctx::F_RES),
            (FCARRY, ctx::F_CARRY),
            (FBITS, ctx::F_BITS),
            (BUD, ctx::BUDGET),
        ] {
            f.local_get(CTX);
            f.local_get(local);
            f.i64_store(at);
        }
        for r in (0..16u32).filter(|r| self.xmm_used & (1 << r) != 0) {
            f.local_get(CTX);
            f.local_get(XMM0 + r);
            f.v128_store(ctx::XMM + 16 * r);
        }
        f.local_get(EXIT);
        f.code.finish()
    }

    /// The index of the block at `target`, added to the module if it is
    /// in the region and there is room; None: the branch leaves.
    fn enqueue(&mut self, target: u64) -> Option<u32> {
        if let Some(k) = self.blocks.iter().position(|b| b.rip == target) {
            return Some(k as u32);
        }
        let page = target & !(ctx::PAGE - 1);
        let span = self.opts.span_pages * ctx::PAGE;
        let near = page >= self.entry_page.saturating_sub(span)
            && page <= self.entry_page.saturating_add(span);
        if !near || self.blocks.len() as u32 >= self.opts.max_blocks || !self.fetchable(target) {
            return None;
        }
        self.blocks.try_reserve(1).ok()?;
        self.blocks.extend([BlockInfo { rip: target, insns: 0, guest_len: 0, stop: None }]);
        Some(self.blocks.len() as u32 - 1)
    }

    /// Whether the instruction at `rip` can be fetched whole: not when its
    /// bytes end at a page the program cannot execute or that is not
    /// mapped yet (an image's page before its first touch). Such code is
    /// never a block (the branch to it leaves by NEXT): the dispatcher
    /// translates it once demand paging brought its page, or the
    /// interpreter raises the fault.
    fn fetchable(&mut self, rip: u64) -> bool {
        let mut buf = [0u8; 15];
        let n = self.code.fetch(rip, &mut buf);
        n == buf.len() || decode::decode(&buf[..n]).is_ok()
    }

    /// Block j's body.
    fn block(&mut self, j: u32) -> Result<Vec<u8>, Refused> {
        let start = self.blocks[j as usize].rip;
        self.f = Func::with_depth(j + 2);
        self.rip = start;
        self.next = start;
        self.k = 0;
        self.known = Known::Unknown;
        // The budget, another thread's request to stop, a change to the
        // space's pages since the TLB was filled.
        self.f.local_get(BUD);
        self.f.i64_const(0);
        self.f.i64_le_s();
        self.f.local_get(STOPA);
        self.f.i32_atomic_load(0);
        self.f.i32_or();
        self.f.local_get(GENA);
        self.f.i32_atomic_load(0);
        self.f.local_get(GEN);
        self.f.i32_ne();
        self.f.i32_or();
        self.f.if_();
        self.exit_to(exit::BUDGET, Rip::Const(start));
        self.f.end();
        if self.opts.blocks_run && j < 64 {
            self.f.local_get(CTX);
            self.f.local_get(CTX);
            self.f.i64_load(ctx::RAN);
            self.f.u64_const(1 << j);
            self.f.i64_or();
            self.f.i64_store(ctx::RAN);
        }
        let mut stop = None;
        loop {
            if self.k >= self.opts.max_insns {
                self.goto(self.rip);
                break;
            }
            let mut buf = [0u8; 15];
            let n = self.code.fetch(self.rip, &mut buf);
            let insn = match decode::decode(&buf[..n]) {
                Ok(i) => i,
                // Cut off by a page it cannot fetch (`fetchable`): the
                // block leaves by NEXT before it. Only a region's entry
                // can start at such an instruction (`enqueue` keeps it
                // out of the others), and is refused below.
                Err(_) if n < buf.len() && self.k > 0 => {
                    self.goto(self.rip);
                    break;
                }
                Err(_) => {
                    stop = Some(Stop { bytes: buf, len: 0 });
                    self.exit_to(exit::INTERP, Rip::Const(self.rip));
                    break;
                }
            };
            self.next = self.rip.wrapping_add(u64::from(insn.len));
            let mark = self.f.mark();
            let known = self.known;
            match self.insn(&insn) {
                Ok(flow) => {
                    self.k += 1;
                    let last = self.next.wrapping_sub(1) & !(ctx::PAGE - 1);
                    self.first_page = self.first_page.min(self.rip & !(ctx::PAGE - 1));
                    self.last_page = self.last_page.max(last);
                    self.rip = self.next;
                    if let Flow::Ended = flow {
                        break;
                    }
                }
                Err(Unsup) => {
                    self.f.undo(mark);
                    self.known = known;
                    stop = Some(Stop { bytes: buf, len: insn.len });
                    self.exit_to(exit::INTERP, Rip::Const(self.rip));
                    break;
                }
            }
        }
        let b = &mut self.blocks[j as usize];
        b.insns = self.k;
        b.guest_len = self.rip.wrapping_sub(start) as u32;
        b.stop = stop;
        let f = core::mem::take(&mut self.f);
        Ok(f.code.finish()?)
    }

    // ---- exits -----------------------------------------------------------------

    /// Takes what the block retired so far from the budget.
    fn retire(&mut self) {
        if self.k > 0 {
            self.f.local_get(BUD);
            self.f.i64_const(i64::from(self.k));
            self.f.i64_sub();
            self.f.local_set(BUD);
        }
    }

    /// Leaves `run` with `code`, rip from `rip`.
    fn exit_to(&mut self, code: i32, rip: Rip) {
        self.retire();
        self.f.local_get(CTX);
        match rip {
            Rip::Const(v) => self.f.u64_const(v),
            Rip::Local(l) => self.f.local_get(l),
        }
        self.f.i64_store(ctx::RIP);
        self.f.i32_const(code);
        self.f.local_set(EXIT);
        self.f.br(OUT);
    }

    /// Goes to `target`: the module's block there, or a NEXT exit.
    /// Counts the instruction being translated as retired (`k` + 1) when
    /// called from inside it (`inside`).
    fn goto_after(&mut self, target: u64, inside: bool) {
        if inside {
            self.k += 1;
        }
        match self.enqueue(target) {
            Some(j) => {
                self.retire();
                self.f.i32_const(j as i32);
                self.f.local_set(IDX);
                self.f.br(TOP);
            }
            None => self.exit_to(exit::NEXT, Rip::Const(target)),
        }
        if inside {
            self.k -= 1;
        }
    }

    fn goto(&mut self, target: u64) {
        self.goto_after(target, false);
    }

    /// The instruction leaves to the interpreter (from inside it, before
    /// any change).
    fn interp_here(&mut self) {
        self.exit_to(exit::INTERP, Rip::Const(self.rip));
    }

    // ---- memory ------------------------------------------------------------------

    /// VA = the memory operand's address (`seg`: with FS/GS's base).
    fn ea(&mut self, i: &Insn, seg: bool) {
        let m = i.mem.expect("a memory operand");
        let mut c = m.disp as i64 as u64;
        if m.base == RIP {
            c = c.wrapping_add(self.next);
        }
        self.f.u64_const(c);
        if m.base != NONE && m.base != RIP {
            self.f.local_get(reg(m.base));
            self.f.i64_add();
        }
        if m.index != NONE {
            self.f.local_get(reg(m.index));
            if m.scale > 1 {
                self.f.i64_const(i64::from(m.scale.trailing_zeros()));
                self.f.i64_shl();
            }
            self.f.i64_add();
        }
        if m.addr32 {
            self.f.i64_const(0xffff_ffff);
            self.f.i64_and();
        }
        if seg {
            self.seg_base(i);
        }
        self.f.local_set(VA);
    }

    /// Adds FS's or GS's base to the i64 on the stack.
    fn seg_base(&mut self, i: &Insn) {
        let at = match i.seg {
            Seg::None => return,
            Seg::Fs => ctx::FS_BASE,
            Seg::Gs => ctx::GS_BASE,
        };
        self.f.local_get(CTX);
        self.f.i64_load(at);
        self.f.i64_add();
    }

    /// Probes the TLB for `size` bytes at VA (`write`: for writing,
    /// which covers reading); a miss leaves by MEM. `host` = the bytes'
    /// address in linear memory.
    fn probe(&mut self, size: u8, write: bool, host: u32) {
        let f = &mut self.f;
        f.local_get(VA);
        f.i32_wrap_i64();
        f.i32_const(12);
        f.i32_shr_u();
        f.i32_const((ctx::TLB_ENTRIES - 1) as i32);
        f.i32_and();
        f.i32_const(ctx::TLB_ENTRY.trailing_zeros() as i32);
        f.i32_shl();
        f.local_get(TLBL);
        f.i32_add();
        f.local_tee(E);
        f.i64_load(if write { ctx::T_WRITE } else { ctx::T_READ });
        // The page of the access's last byte: one the entry is for
        // only if the access stays in the page.
        f.local_get(VA);
        if size > 1 {
            f.i64_const(i64::from(size) - 1);
            f.i64_add();
        }
        f.u64_const(!(ctx::PAGE - 1));
        f.i64_and();
        f.i64_ne();
        f.if_();
        f.local_get(CTX);
        f.local_get(VA);
        f.i64_store(ctx::EXIT_VA);
        f.local_get(CTX);
        f.i32_const((u32::from(size) | if write { MEM_WRITE } else { 0 }) as i32);
        f.i32_store(ctx::EXIT_KIND);
        self.exit_to(exit::MEM, Rip::Const(self.rip));
        self.f.end();
        let f = &mut self.f;
        f.local_get(VA);
        f.i32_wrap_i64();
        f.local_get(E);
        f.i32_load(ctx::T_ADDEND);
        f.i32_add();
        f.local_set(host);
    }

    /// Pushes the `size` bytes at `host` (zero-extended): an atomic load
    /// where `Options::ordered` asks for one and they are aligned.
    fn load_at(&mut self, host: u32, size: u8) {
        let f = &mut self.f;
        if !self.opts.ordered {
            f.local_get(host);
            f.i64_load_n(size, 0);
        } else if size == 1 {
            f.local_get(host);
            f.i64_atomic_load_n(1, 0);
        } else {
            f.local_get(host);
            f.i32_const(i32::from(size) - 1);
            f.i32_and();
            f.if_val(Val::I64);
            f.local_get(host);
            f.i64_load_n(size, 0);
            f.else_();
            f.local_get(host);
            f.i64_atomic_load_n(size, 0);
            f.end();
        }
    }

    /// Stores `val`'s low `size` bytes at `host` (as `load_at`).
    fn store_at(&mut self, host: u32, size: u8, val: u32) {
        let f = &mut self.f;
        if !self.opts.ordered {
            f.local_get(host);
            f.local_get(val);
            f.i64_store_n(size, 0);
        } else if size == 1 {
            f.local_get(host);
            f.local_get(val);
            f.i64_atomic_store_n(1, 0);
        } else {
            f.local_get(host);
            f.i32_const(i32::from(size) - 1);
            f.i32_and();
            f.if_();
            f.local_get(host);
            f.local_get(val);
            f.i64_store_n(size, 0);
            f.else_();
            f.local_get(host);
            f.local_get(val);
            f.i64_atomic_store_n(size, 0);
            f.end();
        }
    }

    // ---- registers -----------------------------------------------------------------

    /// Pushes register `r`'s low `size` bytes (AH-BH without REX).
    fn get(&mut self, r: u8, size: u8, rex: bool) {
        match size {
            1 if !rex && (4..8).contains(&r) => {
                self.f.local_get(reg(r - 4));
                self.f.i64_const(8);
                self.f.i64_shr_u();
                self.f.i64_const(0xff);
                self.f.i64_and();
            }
            8 => self.f.local_get(reg(r)),
            _ => {
                self.f.local_get(reg(r));
                self.f.u64_const(mask(size));
                self.f.i64_and();
            }
        }
    }

    /// Writes `val` to register `r` as the interpreter's `set_reg`.
    fn set(&mut self, r: u8, size: u8, rex: bool, val: u32) {
        let f = &mut self.f;
        match size {
            1 if !rex && (4..8).contains(&r) => {
                let d = reg(r - 4);
                f.local_get(d);
                f.u64_const(!0xff00);
                f.i64_and();
                f.local_get(val);
                f.i64_const(0xff);
                f.i64_and();
                f.i64_const(8);
                f.i64_shl();
                f.i64_or();
                f.local_set(d);
            }
            1 | 2 => {
                let d = reg(r);
                f.local_get(d);
                f.u64_const(!mask(size));
                f.i64_and();
                f.local_get(val);
                f.u64_const(mask(size));
                f.i64_and();
                f.i64_or();
                f.local_set(d);
            }
            4 => {
                f.local_get(val);
                f.i64_const(0xffff_ffff);
                f.i64_and();
                f.local_set(reg(r));
            }
            _ => {
                f.local_get(val);
                f.local_set(reg(r));
            }
        }
    }

    /// Reads the r/m operand into `dst` (a register, or memory probed
    /// for reading).
    fn read_rm(&mut self, i: &Insn, size: u8, dst: u32) {
        if i.mem.is_some() {
            self.ea(i, true);
            self.probe(size, false, H);
            self.load_at(H, size);
        } else {
            self.get(i.rm(), size, i.rex != 0);
        }
        self.f.local_set(dst);
    }

    /// For a read-modify-write of r/m: `dst` = its value (memory probed
    /// for writing, its address in H).
    fn read_rm_for_write(&mut self, i: &Insn, size: u8, dst: u32) {
        if i.mem.is_some() {
            self.ea(i, true);
            self.probe(size, true, H);
            self.rmw_load(size);
        } else {
            self.get(i.rm(), size, i.rex != 0);
        }
        self.f.local_set(dst);
    }

    /// Pushes the `size` bytes at H (probed for writing) for a
    /// read-modify-write. An atomic one (`locked`) needs them aligned (a
    /// WebAssembly atomic access traps otherwise; misaligned, or split
    /// across pages, x86's lock is the interpreter's) and opens a loop
    /// here: the value loaded atomically, kept in LK, the new one stored
    /// by `write_rm` with a compare-and-exchange that goes round again
    /// if another thread changed it meanwhile. Between the two only
    /// locals change (the flags record is set after `write_rm`).
    fn rmw_load(&mut self, size: u8) {
        if !self.locked {
            self.load_at(H, size);
            return;
        }
        self.need_aligned(size);
        let l = self.f.loop_();
        self.lock_loop = Some(l);
        self.f.local_get(H);
        self.f.i64_atomic_load_n(size, 0);
        self.f.local_tee(LK);
    }

    /// Leaves for the interpreter unless H is a multiple of `size`.
    fn need_aligned(&mut self, size: u8) {
        if size > 1 {
            self.f.local_get(H);
            self.f.i32_const(i32::from(size) - 1);
            self.f.i32_and();
            self.f.if_();
            self.interp_here();
            self.f.end();
        }
    }

    /// Writes `val` to r/m after `read_rm_for_write` (or `probe_rm_write`).
    fn write_rm(&mut self, i: &Insn, size: u8, val: u32) {
        if let Some(l) = self.lock_loop.take() {
            let f = &mut self.f;
            f.local_get(H);
            f.local_get(LK);
            f.local_get(val);
            f.i64_atomic_cmpxchg_n(size, 0);
            f.local_get(LK);
            f.i64_ne();
            f.br_if(l);
            f.end();
        } else if i.mem.is_some() {
            self.store_at(H, size, val);
        } else {
            self.set(i.rm(), size, i.rex != 0, val);
        }
    }

    /// Probes r/m for a write that reads nothing (MOV, SETcc).
    fn probe_rm_write(&mut self, i: &Insn, size: u8) {
        if i.mem.is_some() {
            self.ea(i, true);
            self.probe(size, true, H);
        }
    }

    // ---- flags ---------------------------------------------------------------------

    /// The record set by an arithmetic or logical operation: operands in
    /// T0, T1 and the result in T2, already masked to `size`; the carry
    /// in from `carry` (ADC, SBB, INC, DEC).
    fn set_lazy(&mut self, op: FOpK, size: u8, carry: Option<u32>) {
        let f = &mut self.f;
        f.local_get(T0);
        f.local_set(FA);
        f.local_get(T1);
        f.local_set(FB);
        f.local_get(T2);
        f.local_set(FRES);
        if let Some(c) = carry {
            f.local_get(c);
            f.local_set(FCARRY);
        }
        f.i32_const(op as i32);
        f.local_set(FOP);
        f.i32_const(i32::from(size));
        f.local_set(FSIZE);
        self.known = Known::Op(op, size);
    }

    /// Pushes the six status flags (`Flags::status`).
    fn status(&mut self) {
        if let Known::Op(FOpK::Bits, _) = self.known {
            self.f.local_get(FBITS);
            self.f.u64_const(STATUS);
            self.f.i64_and();
            return;
        }
        for l in [FOP, FSIZE, FA, FB, FRES, FCARRY, FBITS] {
            self.f.local_get(l);
        }
        self.f.call(F_STATUS);
    }

    /// Pushes RFLAGS (`Flags::get`).
    fn rflags(&mut self) {
        self.f.local_get(FBITS);
        self.f.u64_const(!STATUS);
        self.f.i64_and();
        self.status();
        self.f.i64_or();
        self.f.i64_const(2);
        self.f.i64_or();
    }

    /// `Flags::put_status(which, value)`, the value in `val` (masked to
    /// `which` here).
    fn put_status(&mut self, which: u64, val: u32) {
        if which == STATUS {
            self.f.local_get(FBITS);
            self.f.u64_const(!STATUS);
            self.f.i64_and();
            self.f.i64_const(2);
            self.f.i64_or();
        } else {
            self.rflags();
            self.f.u64_const(!which);
            self.f.i64_and();
        }
        self.f.local_get(val);
        self.f.u64_const(which);
        self.f.i64_and();
        self.f.i64_or();
        self.f.local_set(FBITS);
        self.f.i32_const(FOpK::Bits as i32);
        self.f.local_set(FOP);
        self.known = Known::Op(FOpK::Bits, 8);
    }

    /// Sets RFLAGS as a whole from `val` (`Flags::put`).
    fn put_flags(&mut self, val: u32) {
        self.f.local_get(val);
        self.f.i64_const(2);
        self.f.i64_or();
        self.f.local_set(FBITS);
        self.f.i32_const(FOpK::Bits as i32);
        self.f.local_set(FOP);
        self.known = Known::Op(FOpK::Bits, 8);
    }

    /// Pushes CF as an i64 0 or 1 (`Flags::cf`).
    fn cf(&mut self) {
        match self.known {
            Known::Op(FOpK::Sub, _) => {
                self.f.local_get(FA);
                self.f.local_get(FB);
                self.f.i64_lt_u();
                self.f.i64_extend_i32_u();
            }
            Known::Op(FOpK::Logic, _) => self.f.i64_const(0),
            Known::Op(FOpK::Add, _) => {
                self.f.local_get(FRES);
                self.f.local_get(FA);
                self.f.i64_lt_u();
                self.f.i64_extend_i32_u();
            }
            Known::Op(FOpK::Inc | FOpK::Dec, _) => self.f.local_get(FCARRY),
            Known::Op(FOpK::Bits, _) => {
                self.f.local_get(FBITS);
                self.f.i64_const(1);
                self.f.i64_and();
            }
            _ => {
                self.status();
                self.f.i64_const(1);
                self.f.i64_and();
            }
        }
    }

    /// Pushes `v` (a local holding a value of `size` bytes) sign-extended.
    fn sx(&mut self, v: u32, size: u8) {
        self.f.local_get(v);
        match size {
            1 => self.f.i64_extend8_s(),
            2 => self.f.i64_extend16_s(),
            4 => self.f.i64_extend32_s(),
            _ => {}
        }
    }

    /// Pushes the condition `cc` (a Jcc's low four bits) as an i32 0/1
    /// (`Flags::cond`).
    fn cond(&mut self, cc: u8) {
        let neg = cc & 1 != 0;
        let fast = match (self.known, cc >> 1) {
            (Known::Op(FOpK::Sub, size), base @ (1 | 2 | 3 | 4 | 6 | 7)) => {
                match base {
                    1 => {
                        self.f.local_get(FA);
                        self.f.local_get(FB);
                        self.f.i64_lt_u();
                    }
                    2 => {
                        self.f.local_get(FRES);
                        self.f.i64_eqz();
                    }
                    3 => {
                        self.f.local_get(FA);
                        self.f.local_get(FB);
                        self.f.i64_le_u();
                    }
                    4 => {
                        self.f.local_get(FRES);
                        self.f.u64_const(sign_bit(size));
                        self.f.i64_and();
                        self.f.i64_const(0);
                        self.f.i64_ne();
                    }
                    6 => {
                        self.sx(FA, size);
                        self.sx(FB, size);
                        self.f.i64_lt_s();
                    }
                    _ => {
                        self.sx(FA, size);
                        self.sx(FB, size);
                        self.f.i64_le_s();
                    }
                }
                true
            }
            (Known::Op(FOpK::Logic, size), base @ (0 | 1 | 2 | 3 | 4 | 6 | 7)) => {
                match base {
                    0 | 1 => self.f.i32_const(0),
                    2 | 3 => {
                        self.f.local_get(FRES);
                        self.f.i64_eqz();
                    }
                    4 | 6 => {
                        self.f.local_get(FRES);
                        self.f.u64_const(sign_bit(size));
                        self.f.i64_and();
                        self.f.i64_const(0);
                        self.f.i64_ne();
                    }
                    _ => {
                        self.f.local_get(FRES);
                        self.f.i64_eqz();
                        self.f.local_get(FRES);
                        self.f.u64_const(sign_bit(size));
                        self.f.i64_and();
                        self.f.i64_const(0);
                        self.f.i64_ne();
                        self.f.i32_or();
                    }
                }
                true
            }
            (Known::Op(FOpK::Add | FOpK::Adc | FOpK::Sbb | FOpK::Inc | FOpK::Dec, size), 2 | 4) => {
                if cc >> 1 == 2 {
                    self.f.local_get(FRES);
                    self.f.i64_eqz();
                } else {
                    self.f.local_get(FRES);
                    self.f.u64_const(sign_bit(size));
                    self.f.i64_and();
                    self.f.i64_const(0);
                    self.f.i64_ne();
                }
                true
            }
            _ => false,
        };
        if !fast {
            self.status();
            self.f.local_set(T5);
            let f = &mut self.f;
            let bit = |f: &mut Func, n: i64| {
                f.local_get(T5);
                if n != 0 {
                    f.i64_const(n);
                    f.i64_shr_u();
                }
            };
            match cc >> 1 {
                0 => bit(f, 11),
                1 => bit(f, 0),
                2 => bit(f, 6),
                3 => {
                    bit(f, 0);
                    bit(f, 6);
                    f.i64_or();
                }
                4 => bit(f, 7),
                5 => bit(f, 2),
                6 => {
                    bit(f, 7);
                    bit(f, 11);
                    f.i64_xor();
                }
                _ => {
                    bit(f, 7);
                    bit(f, 11);
                    f.i64_xor();
                    bit(f, 6);
                    f.i64_or();
                }
            }
            f.i64_const(1);
            f.i64_and();
            f.i32_wrap_i64();
        }
        if neg {
            self.f.i32_eqz();
        }
    }

    /// Pushes ZF | SF | PF of `res` (a local, `size` bytes, masked).
    fn szp(&mut self, size: u8, res: u32) {
        let f = &mut self.f;
        f.local_get(res);
        f.i64_eqz();
        f.i64_extend_i32_u();
        f.i64_const(6);
        f.i64_shl();
        f.local_get(res);
        f.i64_const(i64::from(size) * 8 - 1);
        f.i64_shr_u();
        f.i64_const(1);
        f.i64_and();
        f.i64_const(7);
        f.i64_shl();
        f.i64_or();
        f.local_get(res);
        f.i64_const(0xff);
        f.i64_and();
        f.i64_popcnt();
        f.i64_const(1);
        f.i64_and();
        f.i64_const(1);
        f.i64_xor();
        f.i64_const(2);
        f.i64_shl();
        f.i64_or();
    }

    // ---- the instructions --------------------------------------------------------

    fn insn(&mut self, i: &Insn) -> T {
        // XCHG with memory is atomic without LOCK.
        self.locked = i.pfx & decode::LOCK != 0
            || (i.map == Map::Primary && matches!(i.op, 0x86 | 0x87) && i.mem.is_some());
        if i.pfx & decode::LOCK != 0 && !Self::lockable(i) {
            // #UD: the interpreter's.
            return Err(Unsup);
        }
        let r = match i.map {
            Map::Primary => self.primary(i),
            Map::M0F => self.map0f(i),
            _ => Err(Unsup),
        };
        // Only a refused instruction (its code undone) leaves one open.
        self.lock_loop = None;
        r
    }

    /// Whether LOCK is allowed on `i` (SDM "LOCK": these, with a memory
    /// destination; x64emu's `check_lock`).
    fn lockable(i: &Insn) -> bool {
        i.mem.is_some()
            && match i.map {
                Map::Primary => match i.op {
                    0x00..=0x3f => i.op & 7 < 2 && i.op >> 3 != 7,
                    0x80 | 0x81 | 0x83 => i.ext() != 7,
                    0x86 | 0x87 => true,
                    0xf6 | 0xf7 => matches!(i.ext(), 2 | 3),
                    0xfe | 0xff => i.ext() < 2,
                    _ => false,
                },
                Map::M0F => match i.op {
                    0xab | 0xb3 | 0xbb | 0xb0 | 0xb1 | 0xc0 | 0xc1 => true,
                    0xba => i.ext() >= 5,
                    _ => false,
                },
                _ => false,
            }
    }

    fn bsize(i: &Insn) -> u8 {
        if i.op & 1 == 0 { 1 } else { i.osize() }
    }

    #[allow(clippy::too_many_lines)]
    fn primary(&mut self, i: &Insn) -> T {
        let op = i.op;
        let rex = i.rex != 0;
        match op {
            0x00..=0x3f if op & 7 < 6 => {
                let alu = op >> 3;
                let size = Self::bsize(i);
                match op & 7 {
                    0 | 1 => {
                        // r/m op= reg: the register is read first (the
                        // interpreter's order; r/m may be the same one).
                        self.get(i.reg(), size, rex);
                        self.f.local_set(T1);
                        if alu == 7 {
                            self.read_rm(i, size, T0);
                        } else {
                            self.read_rm_for_write(i, size, T0);
                        }
                        self.alu(i, alu, size);
                    }
                    2 | 3 => {
                        self.read_rm(i, size, T1);
                        self.get(i.reg(), size, rex);
                        self.f.local_set(T0);
                        self.alu_reg(alu, size, i.reg(), rex);
                    }
                    _ => {
                        self.f.u64_const(i.imm & mask(size));
                        self.f.local_set(T1);
                        self.get(0, size, true);
                        self.f.local_set(T0);
                        self.alu_reg(alu, size, 0, true);
                    }
                }
            }
            0x50..=0x57 => {
                if i.osize64() != 8 {
                    return Err(Unsup);
                }
                self.f.local_get(reg(i.op_reg()));
                self.f.local_set(T0);
                self.push(T0);
            }
            0x58..=0x5f => {
                if i.osize64() != 8 {
                    return Err(Unsup);
                }
                self.pop_into(T0);
                self.set(i.op_reg(), 8, true, T0);
            }
            0x63 => {
                let size = i.osize();
                self.read_rm(i, 4.min(size), T0);
                if size == 8 {
                    self.f.local_get(T0);
                    self.f.i64_extend32_s();
                    self.f.local_set(T0);
                }
                self.set(i.reg(), size, rex, T0);
            }
            0x68 | 0x6a => {
                if i.osize64() != 8 {
                    return Err(Unsup);
                }
                self.f.u64_const(i.imm);
                self.f.local_set(T0);
                self.push(T0);
            }
            0x69 | 0x6b => {
                let size = i.osize();
                self.read_rm(i, size, T0);
                self.f.u64_const(i.imm & mask(size));
                self.f.local_set(T1);
                self.imul2(size);
                self.set(i.reg(), size, rex, T2);
            }
            0x70..=0x7f => {
                let target = self.next.wrapping_add(i.imm);
                self.jcc(op & 0xf, target);
                return Ok(Flow::Ended);
            }
            0x80 | 0x81 | 0x83 => {
                let size = if op == 0x80 { 1 } else { i.osize() };
                let alu = i.ext();
                self.f.u64_const(i.imm & mask(size));
                self.f.local_set(T1);
                if alu == 7 {
                    self.read_rm(i, size, T0);
                } else {
                    self.read_rm_for_write(i, size, T0);
                }
                self.alu(i, alu, size);
            }
            0x84 | 0x85 => {
                let size = Self::bsize(i);
                self.read_rm(i, size, T0);
                self.get(i.reg(), size, rex);
                self.f.local_set(T1);
                self.logic_flags(size);
            }
            0x86 | 0x87 if i.mem.is_some() => {
                // Atomic (`locked`): the register's value stored in the
                // loop `rmw_load` opens.
                let size = Self::bsize(i);
                self.get(i.reg(), size, rex);
                self.f.local_set(T1);
                self.read_rm_for_write(i, size, T0);
                self.write_rm(i, size, T1);
                self.set(i.reg(), size, rex, T0);
            }
            0x86 | 0x87 => {
                let size = Self::bsize(i);
                self.get(i.reg(), size, rex);
                self.f.local_set(T1);
                self.get(i.rm(), size, rex);
                self.f.local_set(T0);
                self.set(i.rm(), size, rex, T1);
                self.set(i.reg(), size, rex, T0);
            }
            0x88..=0x8b => {
                let size = Self::bsize(i);
                if op < 0x8a {
                    self.get(i.reg(), size, rex);
                    self.f.local_set(T0);
                    self.probe_rm_write(i, size);
                    self.write_rm(i, size, T0);
                } else {
                    self.read_rm(i, size, T0);
                    self.set(i.reg(), size, rex, T0);
                }
            }
            0x8d => {
                if i.mem.is_none() {
                    return Err(Unsup);
                }
                self.ea(i, false);
                self.set(i.reg(), i.osize(), rex, VA);
            }
            0x8f => {
                // POP r/m: the register form (the memory form's address
                // is computed after RSP moves: the interpreter's).
                if i.ext() != 0 || i.mem.is_some() || i.osize64() != 8 {
                    return Err(Unsup);
                }
                self.pop_into(T0);
                self.set(i.rm(), 8, true, T0);
            }
            0x90 if i.rex & 1 == 0 => {}
            0x90..=0x97 => {
                let size = i.osize();
                let r = i.op_reg();
                self.get(r, size, true);
                self.f.local_set(T0);
                self.get(0, size, true);
                self.f.local_set(T1);
                self.set(r, size, true, T1);
                self.set(0, size, true, T0);
            }
            0x98 => {
                self.f.local_get(reg(0));
                match i.osize() {
                    2 => {
                        self.f.i64_extend8_s();
                        self.f.local_set(T0);
                        self.set(0, 2, true, T0);
                    }
                    4 => {
                        self.f.i64_extend16_s();
                        self.f.local_set(T0);
                        self.set(0, 4, true, T0);
                    }
                    _ => {
                        self.f.i64_extend32_s();
                        self.f.local_set(reg(0));
                    }
                }
            }
            0x99 => {
                // CWD/CDQ/CQO: rDX = 0 or all ones by rAX's sign.
                let size = i.osize();
                self.f.i64_const(0);
                self.f.local_get(reg(0));
                self.f.i64_const(i64::from(size) * 8 - 1);
                self.f.i64_shr_u();
                self.f.i64_const(1);
                self.f.i64_and();
                self.f.i64_sub();
                self.f.local_set(T0);
                self.set(2, size, true, T0);
            }
            0x9b => {}
            0x9c => {
                if i.osize64() != 8 {
                    return Err(Unsup);
                }
                self.rflags();
                self.f.u64_const(!((1u64 << 16) | (1 << 17)));
                self.f.i64_and();
                self.f.local_set(T0);
                self.push(T0);
            }
            0x9d => {
                if i.osize64() != 8 {
                    return Err(Unsup);
                }
                self.pop_value(T0);
                // Nothing changed yet: RSP moves with the flags.
                self.rflags();
                self.f.u64_const(!USER_WRITABLE);
                self.f.i64_and();
                self.f.local_get(T0);
                self.f.u64_const(USER_WRITABLE);
                self.f.i64_and();
                self.f.i64_or();
                self.f.local_set(T1);
                self.pop_commit();
                self.put_flags(T1);
                // TF, DF and AC may have changed: the dispatcher looks.
                self.k += 1;
                self.exit_to(exit::NEXT, Rip::Const(self.next));
                self.k -= 1;
                return Ok(Flow::Ended);
            }
            0x9e => {
                self.f.local_get(reg(0));
                self.f.i64_const(8);
                self.f.i64_shr_u();
                self.f.local_set(T0);
                self.put_status(CF | PF | AF | ZF | SF, T0);
            }
            0x9f => {
                self.rflags();
                self.f.u64_const(CF | PF | AF | ZF | SF);
                self.f.i64_and();
                self.f.i64_const(2);
                self.f.i64_or();
                self.f.local_set(T0);
                self.set(4, 1, false, T0);
            }
            0xa0..=0xa3 => {
                let size = Self::bsize(i);
                let mut a = i.imm;
                if i.pfx & decode::ADDRSIZE != 0 {
                    a &= 0xffff_ffff;
                }
                self.f.u64_const(a);
                self.seg_base(i);
                self.f.local_set(VA);
                if op < 0xa2 {
                    self.probe(size, false, H);
                    self.load_at(H, size);
                    self.f.local_set(T0);
                    self.set(0, size, true, T0);
                } else {
                    self.probe(size, true, H);
                    self.store_at(H, size, reg(0));
                }
            }
            0xa8 | 0xa9 => {
                let size = Self::bsize(i);
                self.get(0, size, true);
                self.f.local_set(T0);
                self.f.u64_const(i.imm & mask(size));
                self.f.local_set(T1);
                self.logic_flags(size);
            }
            0xa4 | 0xaa if i.rep != 0 => return self.rep_string(i),
            0xb0..=0xb7 => {
                self.f.u64_const(i.imm);
                self.f.local_set(T0);
                self.set(i.op_reg(), 1, rex, T0);
            }
            0xb8..=0xbf => {
                self.f.u64_const(i.imm);
                self.f.local_set(T0);
                self.set(i.op_reg(), i.osize(), true, T0);
            }
            0xc0 | 0xc1 | 0xd0..=0xd3 => return self.shift(i),
            0xc2 | 0xc3 => {
                if i.osize64() != 8 {
                    return Err(Unsup);
                }
                self.pop_value(T0);
                let pops = if op == 0xc2 { i.imm } else { 0 };
                self.f.local_get(reg(4));
                self.f.u64_const(8u64.wrapping_add(pops));
                self.f.i64_add();
                self.f.local_set(reg(4));
                self.k += 1;
                self.exit_to(exit::NEXT, Rip::Local(T0));
                self.k -= 1;
                return Ok(Flow::Ended);
            }
            0xc6 | 0xc7 => {
                if i.ext() != 0 {
                    return Err(Unsup);
                }
                let size = Self::bsize(i);
                self.f.u64_const(i.imm & mask(size));
                self.f.local_set(T0);
                self.probe_rm_write(i, size);
                self.write_rm(i, size, T0);
            }
            0xc9 => {
                if i.osize64() != 8 {
                    return Err(Unsup);
                }
                self.f.local_get(reg(5));
                self.f.local_set(VA);
                self.probe(8, false, H);
                self.load_at(H, 8);
                self.f.local_set(T0);
                self.f.local_get(reg(5));
                self.f.i64_const(8);
                self.f.i64_add();
                self.f.local_set(reg(4));
                self.f.local_get(T0);
                self.f.local_set(reg(5));
            }
            0xe8 => {
                self.f.u64_const(self.next);
                self.f.local_set(T0);
                self.push(T0);
                // The return address is a block of the module too.
                let _ = self.enqueue(self.next);
                let target = self.next.wrapping_add(i.imm);
                self.goto_after(target, true);
                return Ok(Flow::Ended);
            }
            0xe9 | 0xeb => {
                let target = self.next.wrapping_add(i.imm);
                self.goto_after(target, true);
                return Ok(Flow::Ended);
            }
            0xf5 => {
                self.cf();
                self.f.i64_const(1);
                self.f.i64_xor();
                self.f.local_set(T0);
                self.put_status(CF, T0);
            }
            0xf8 | 0xf9 => {
                self.f.i64_const(if op == 0xf9 { 1 } else { 0 });
                self.f.local_set(T0);
                self.put_status(CF, T0);
            }
            0xfc | 0xfd => {
                self.f.local_get(FBITS);
                if op == 0xfc {
                    self.f.u64_const(!DF);
                    self.f.i64_and();
                } else {
                    self.f.u64_const(DF);
                    self.f.i64_or();
                }
                self.f.local_set(FBITS);
            }
            0xf6 | 0xf7 => return self.group3(i),
            0xfe | 0xff => return self.group45(i),
            _ => return Err(Unsup),
        }
        Ok(Flow::Next)
    }

    /// REP MOVSB, REP STOSB (F3 or F2: both repeat): x64emu's `string`
    /// step, min(rcx, `REP_CHUNK`) bytes forward, then on to the next
    /// instruction, or back to this one while rcx is not zero (so a long
    /// string meets the stop word and the budget between steps, as the
    /// interpreter's does); it ends its block. Every page the step
    /// touches (two at most each side) is probed before any change, so a
    /// fault, DF set (backwards) or a 32-bit address leaves the whole
    /// instruction to the interpreter, which raises the fault at its
    /// byte. The bytes go in pieces that stay inside a page on both
    /// sides: `memory.copy`, or byte by byte (x86's result) where the
    /// destination overlaps the source ahead of it; `memory.fill`. The
    /// budget takes the step's iterations (at least one), as the
    /// interpreter counts them.
    fn rep_string(&mut self, i: &Insn) -> T {
        if i.asize() != 8 {
            return Err(Unsup);
        }
        let movs = i.op == 0xa4;
        let (rcx, rsi, rdi) = (reg(1), reg(6), reg(7));
        let f = &mut self.f;
        f.local_get(FBITS);
        f.u64_const(DF);
        f.i64_and();
        f.i64_const(0);
        f.i64_ne();
        self.interp_if();
        // T0 = n, the step's bytes.
        let f = &mut self.f;
        f.local_get(rcx);
        f.u64_const(REP_CHUNK);
        f.local_get(rcx);
        f.u64_const(REP_CHUNK);
        f.i64_lt_u();
        f.select();
        f.local_set(T0);
        // Probes: each side's first and last byte.
        self.f.local_get(T0);
        self.f.i64_const(0);
        self.f.i64_ne();
        self.f.if_();
        for last in [false, true] {
            if movs {
                self.string_va(i, rsi, last);
                self.probe(1, false, H);
            }
            self.string_va(i, rdi, last);
            self.probe(1, true, H1);
        }
        self.f.end();
        if self.opts.ordered {
            self.f.atomic_fence();
        }
        // The pieces: T1 bytes left, J0 this piece's.
        let f = &mut self.f;
        f.local_get(T0);
        f.local_set(T1);
        let out = f.block();
        let again = f.loop_();
        f.local_get(T1);
        f.i64_eqz();
        f.br_if(out);
        // T2 = min(T1, the bytes to the end of each side's page: the
        // address's, rsi's with its segment base).
        f.local_get(T1);
        f.local_set(T2);
        let sides: &[u32] = if movs { &[rsi, rdi] } else { &[rdi] };
        for &r in sides {
            self.string_va(i, r, false);
            let f = &mut self.f;
            f.i64_const(ctx::PAGE as i64);
            f.local_get(VA);
            f.u64_const(ctx::PAGE - 1);
            f.i64_and();
            f.i64_sub();
            f.local_tee(T3);
            f.local_get(T2);
            f.local_get(T3);
            f.local_get(T2);
            f.i64_lt_u();
            f.select();
            f.local_set(T2);
        }
        let f = &mut self.f;
        f.local_get(T2);
        f.i32_wrap_i64();
        f.local_set(J0);
        // The piece's host addresses (the probes above made them hit).
        if movs {
            self.string_va(i, rsi, false);
            self.probe(1, false, H);
        }
        self.string_va(i, rdi, false);
        self.probe(1, true, H1);
        let f = &mut self.f;
        if movs {
            // J1 = H1 - H: the destination ahead of the source by less
            // than the piece, byte by byte.
            f.local_get(H1);
            f.local_get(H);
            f.i32_sub();
            f.local_tee(J1);
            f.i32_eqz();
            f.i32_eqz();
            f.local_get(J1);
            f.local_get(J0);
            f.i32_lt_u();
            f.i32_and();
            f.if_();
            f.i32_const(0);
            f.local_set(J1);
            let bytes = f.loop_();
            f.local_get(H1);
            f.local_get(J1);
            f.i32_add();
            f.local_get(H);
            f.local_get(J1);
            f.i32_add();
            f.i64_load8_u(0);
            f.i64_store8(0);
            f.local_get(J1);
            f.i32_const(1);
            f.i32_add();
            f.local_tee(J1);
            f.local_get(J0);
            f.i32_lt_u();
            f.br_if(bytes);
            f.end();
            f.else_();
            f.local_get(H1);
            f.local_get(H);
            f.local_get(J0);
            f.memory_copy();
            f.end();
        } else {
            f.local_get(H1);
            f.local_get(reg(0));
            f.i32_wrap_i64();
            f.local_get(J0);
            f.memory_fill();
        }
        // On: rsi, rdi by the piece, rcx and what is left down.
        let f = &mut self.f;
        for (r, add) in [(rsi, movs), (rdi, true), (rcx, false), (T1, false)] {
            if r == rsi && !add {
                continue;
            }
            f.local_get(r);
            f.local_get(T2);
            if add {
                f.i64_add();
            } else {
                f.i64_sub();
            }
            f.local_set(r);
        }
        f.br(again);
        f.end();
        f.end();
        if self.opts.ordered {
            self.f.atomic_fence();
        }
        // The budget: the step's iterations, the instruction's own one
        // taken as any instruction's (`goto_after`).
        let f = &mut self.f;
        f.local_get(BUD);
        f.local_get(T0);
        f.local_get(T0);
        f.i64_eqz();
        f.i64_extend_i32_u();
        f.i64_add();
        f.i64_const(1);
        f.i64_sub();
        f.i64_sub();
        f.local_set(BUD);
        f.local_get(rcx);
        f.i64_const(0);
        f.i64_ne();
        f.if_();
        self.goto_after(self.rip, true);
        self.f.end();
        self.goto_after(self.next, true);
        Ok(Flow::Ended)
    }

    /// VA = the address in string register `r` (rsi with the source's
    /// segment base, rdi without: ES's is 0), or with `last` of the
    /// step's last byte (T0 bytes on).
    fn string_va(&mut self, i: &Insn, r: u32, last: bool) {
        self.f.local_get(r);
        if last {
            self.f.local_get(T0);
            self.f.i64_add();
            self.f.i64_const(1);
            self.f.i64_sub();
        }
        if r == reg(6) {
            self.seg_base(i);
        }
        self.f.local_set(VA);
    }

    /// Leaves for the interpreter when the i32 on the stack is not 0.
    fn interp_if(&mut self) {
        self.f.if_();
        self.interp_here();
        self.f.end();
    }

    /// CMPXCHG (x64emu's): the accumulator compared with r/m, which gets
    /// the source if they are equal and is written either way (with
    /// itself when not); the flags are CMP's; the accumulator gets r/m's
    /// value when they differ. LOCKed, one compare-and-exchange.
    fn cmpxchg(&mut self, i: &Insn) {
        let size = Self::bsize(i);
        let rex = i.rex != 0;
        self.get(0, size, true);
        self.f.local_set(T0);
        self.get(i.reg(), size, rex);
        self.f.local_set(T3);
        if self.locked {
            self.ea(i, true);
            self.probe(size, true, H);
            self.need_aligned(size);
            let f = &mut self.f;
            f.local_get(H);
            f.local_get(T0);
            f.local_get(T3);
            f.i64_atomic_cmpxchg_n(size, 0);
            f.local_set(T1);
        } else {
            self.read_rm_for_write(i, size, T1);
            let f = &mut self.f;
            f.local_get(T3);
            f.local_get(T1);
            f.local_get(T0);
            f.local_get(T1);
            f.i64_eq();
            f.select();
            f.local_set(T2);
            self.write_rm(i, size, T2);
        }
        let f = &mut self.f;
        f.local_get(T0);
        f.local_get(T1);
        f.i64_sub();
        if size < 8 {
            f.u64_const(mask(size));
            f.i64_and();
        }
        f.local_set(T2);
        self.set_lazy(FOpK::Sub, size, None);
        self.f.local_get(T0);
        self.f.local_get(T1);
        self.f.i64_ne();
        self.f.if_();
        self.set(0, size, true, T1);
        self.f.end();
    }

    /// The ALU operation `alu` on T0 (r/m's value) and T1: the result
    /// written back to r/m unless CMP (`rm`: the destination is r/m).
    fn alu(&mut self, i: &Insn, alu: u8, size: u8) {
        self.alu_value(alu, size);
        if alu != 7 {
            self.write_rm(i, size, T2);
        }
        self.alu_flags(alu, size);
    }

    /// The same with a register destination.
    fn alu_reg(&mut self, alu: u8, size: u8, r: u8, rex: bool) {
        self.alu_value(alu, size);
        if alu != 7 {
            self.set(r, size, rex, T2);
        }
        self.alu_flags(alu, size);
    }

    /// T2 = T0 `alu` T1 masked; T3 = the carry in for ADC and SBB.
    fn alu_value(&mut self, alu: u8, size: u8) {
        if alu == 2 || alu == 3 {
            self.cf();
            self.f.local_set(T3);
        }
        self.f.local_get(T0);
        self.f.local_get(T1);
        match alu {
            0 => self.f.i64_add(),
            1 => self.f.i64_or(),
            2 => {
                self.f.i64_add();
                self.f.local_get(T3);
                self.f.i64_add();
            }
            3 => {
                self.f.i64_sub();
                self.f.local_get(T3);
                self.f.i64_sub();
            }
            4 => self.f.i64_and(),
            6 => self.f.i64_xor(),
            _ => self.f.i64_sub(),
        }
        if size < 8 {
            self.f.u64_const(mask(size));
            self.f.i64_and();
        }
        self.f.local_set(T2);
    }

    fn alu_flags(&mut self, alu: u8, size: u8) {
        match alu {
            0 => self.set_lazy(FOpK::Add, size, None),
            2 => self.set_lazy(FOpK::Adc, size, Some(T3)),
            3 => self.set_lazy(FOpK::Sbb, size, Some(T3)),
            5 | 7 => self.set_lazy(FOpK::Sub, size, None),
            _ => self.set_lazy(FOpK::Logic, size, None),
        }
    }

    /// TEST: T0 & T1.
    fn logic_flags(&mut self, size: u8) {
        self.f.local_get(T0);
        self.f.local_get(T1);
        self.f.i64_and();
        self.f.local_set(T2);
        self.set_lazy(FOpK::Logic, size, None);
    }

    // ---- stack ---------------------------------------------------------------------

    /// PUSH `val` (8 bytes).
    fn push(&mut self, val: u32) {
        self.f.local_get(reg(4));
        self.f.i64_const(8);
        self.f.i64_sub();
        self.f.local_set(VA);
        self.probe(8, true, H1);
        self.store_at(H1, 8, val);
        self.f.local_get(VA);
        self.f.local_set(reg(4));
    }

    /// The 8 bytes at RSP into `dst` (RSP unchanged).
    fn pop_value(&mut self, dst: u32) {
        self.f.local_get(reg(4));
        self.f.local_set(VA);
        self.probe(8, false, H1);
        self.load_at(H1, 8);
        self.f.local_set(dst);
    }

    fn pop_commit(&mut self) {
        self.f.local_get(reg(4));
        self.f.i64_const(8);
        self.f.i64_add();
        self.f.local_set(reg(4));
    }

    fn pop_into(&mut self, dst: u32) {
        self.pop_value(dst);
        self.pop_commit();
    }

    // ---- branches --------------------------------------------------------------------

    fn jcc(&mut self, cc: u8, target: u64) {
        self.cond(cc);
        self.f.if_();
        self.goto_after(target, true);
        self.f.end();
        self.goto_after(self.next, true);
    }

    // ---- shifts ------------------------------------------------------------------------

    /// C0/C1/D0-D3: SHL, SHR, SAR, ROL, ROR (RCL and RCR are the
    /// interpreter's), as `x64emu`'s `shift`.
    fn shift(&mut self, i: &Insn) -> T {
        let kind = i.ext();
        if kind == 2 || kind == 3 {
            return Err(Unsup);
        }
        let size = Self::bsize(i);
        let cmask: u64 = if size == 8 { 0x3f } else { 0x1f };
        let count = match i.op {
            0xc0 | 0xc1 => Some(i.imm & cmask),
            0xd0 | 0xd1 => Some(1),
            _ => None,
        };
        // a in T0 (with the write probed), the count in T3.
        self.read_rm_for_write(i, size, T0);
        match count {
            Some(c) => {
                if c == 0 {
                    // No flag changes; the value is written back (a
                    // 32-bit register is zero-extended).
                    self.write_rm(i, size, T0);
                    return Ok(Flow::Next);
                }
                self.f.u64_const(c);
                self.f.local_set(T3);
                self.shift_body(kind, size);
            }
            None => {
                self.f.local_get(reg(1));
                self.f.u64_const(cmask);
                self.f.i64_and();
                self.f.local_tee(T3);
                self.f.i64_eqz();
                self.f.if_();
                self.f.local_get(T0);
                self.f.local_set(T2);
                self.f.else_();
                self.shift_body(kind, size);
                self.f.end();
                self.known = Known::Unknown;
            }
        }
        self.write_rm(i, size, T2);
        Ok(Flow::Next)
    }

    /// T2 = T0 shifted by T3 (not 0), the flags set.
    fn shift_body(&mut self, kind: u8, size: u8) {
        let bits = i64::from(size) * 8;
        let m = mask(size);
        // top(v): bit bits-1 as 0/1.
        let top = |f: &mut Func, v: u32| {
            f.local_get(v);
            f.i64_const(bits - 1);
            f.i64_shr_u();
            f.i64_const(1);
            f.i64_and();
        };
        match kind {
            0 | 1 => {
                // n = count % bits
                let f = &mut self.f;
                f.local_get(T3);
                f.i64_const(bits - 1);
                f.i64_and();
                f.local_set(T4);
                f.local_get(T0);
                f.local_get(T4);
                if kind == 0 {
                    f.i64_shl()
                } else {
                    f.i64_shr_u()
                }
                f.local_get(T0);
                f.i64_const(bits);
                f.local_get(T4);
                f.i64_sub();
                if kind == 0 {
                    f.i64_shr_u()
                } else {
                    f.i64_shl()
                }
                f.i64_or();
                if size < 8 {
                    f.u64_const(m);
                    f.i64_and();
                }
                f.local_set(T2);
                // cf in T4, then CF | OF << 11 in T4.
                if kind == 0 {
                    f.local_get(T2);
                    f.i64_const(1);
                    f.i64_and();
                    f.local_set(T4);
                    top(f, T2);
                    f.local_get(T4);
                    f.i64_xor();
                } else {
                    top(f, T2);
                    f.local_set(T4);
                    top(f, T2);
                    f.local_get(T2);
                    f.i64_const(bits - 2);
                    f.i64_shr_u();
                    f.i64_const(1);
                    f.i64_and();
                    f.i64_xor();
                }
                f.i64_const(11);
                f.i64_shl();
                f.local_get(T4);
                f.i64_or();
                f.local_set(T4);
                self.put_status(CF | OF, T4);
            }
            4 | 6 => {
                let f = &mut self.f;
                // res = count >= bits ? 0 : (a << count) & m
                f.local_get(T0);
                f.local_get(T3);
                f.i64_shl();
                if size < 8 {
                    f.u64_const(m);
                    f.i64_and();
                }
                f.i64_const(0);
                f.local_get(T3);
                f.i64_const(bits);
                f.i64_lt_u();
                f.select();
                f.local_set(T2);
                // cf = count <= bits && (a >> (bits - count)) & 1
                f.local_get(T0);
                f.i64_const(bits);
                f.local_get(T3);
                f.i64_sub();
                f.i64_shr_u();
                f.i64_const(1);
                f.i64_and();
                f.i64_const(0);
                f.local_get(T3);
                f.i64_const(bits);
                f.i64_le_u();
                f.select();
                f.local_set(T4);
                // status = szp | cf | (top(res) ^ cf) << 11
                self.szp(size, T2);
                let f = &mut self.f;
                f.local_get(T4);
                f.i64_or();
                top(f, T2);
                f.local_get(T4);
                f.i64_xor();
                f.i64_const(11);
                f.i64_shl();
                f.i64_or();
                f.local_set(T4);
                self.put_status(STATUS, T4);
            }
            5 => {
                let f = &mut self.f;
                f.local_get(T0);
                f.local_get(T3);
                f.i64_shr_u();
                f.i64_const(0);
                f.local_get(T3);
                f.i64_const(bits);
                f.i64_lt_u();
                f.select();
                f.local_set(T2);
                f.local_get(T0);
                f.local_get(T3);
                f.i64_const(1);
                f.i64_sub();
                f.i64_shr_u();
                f.i64_const(1);
                f.i64_and();
                f.i64_const(0);
                f.local_get(T3);
                f.i64_const(bits);
                f.i64_le_u();
                f.select();
                f.local_set(T4);
                self.szp(size, T2);
                let f = &mut self.f;
                f.local_get(T4);
                f.i64_or();
                top(f, T0);
                f.i64_const(11);
                f.i64_shl();
                f.i64_or();
                f.local_set(T4);
                self.put_status(STATUS, T4);
            }
            _ => {
                // SAR: sa = a sign-extended; n = min(count, bits - 1).
                self.sx(T0, size);
                self.f.local_set(T5);
                let f = &mut self.f;
                f.local_get(T5);
                f.local_get(T3);
                f.i64_const(bits - 1);
                f.local_get(T3);
                f.i64_const(bits - 1);
                f.i64_lt_u();
                f.select();
                f.i64_shr_s();
                if size < 8 {
                    f.u64_const(m);
                    f.i64_and();
                }
                f.local_set(T2);
                // cf = count >= bits ? top(a) : (sa >> (count - 1)) & 1
                top(f, T0);
                f.local_get(T5);
                f.local_get(T3);
                f.i64_const(1);
                f.i64_sub();
                f.i64_shr_s();
                f.i64_const(1);
                f.i64_and();
                f.local_get(T3);
                f.i64_const(bits);
                f.i64_ge_u();
                f.select();
                f.local_set(T4);
                self.szp(size, T2);
                self.f.local_get(T4);
                self.f.i64_or();
                self.f.local_set(T4);
                self.put_status(STATUS, T4);
            }
        }
    }

    // ---- multiplication and division ---------------------------------------------------

    /// IMUL of two operands: T2 = T0 * T1 (sizes' low bits), the flags.
    fn imul2(&mut self, size: u8) {
        if size == 8 {
            // The high half, signed: hi_u - (a < 0 ? b : 0) - (b < 0 ? a : 0).
            self.mulhs(T0, T1);
            self.f.local_set(T4);
            self.f.local_get(T0);
            self.f.local_get(T1);
            self.f.i64_mul();
            self.f.local_set(T2);
            // Overflow: the high half is not the low half's sign.
            self.f.local_get(T4);
            self.f.local_get(T2);
            self.f.i64_const(63);
            self.f.i64_shr_s();
            self.f.i64_ne();
        } else {
            self.sx(T0, size);
            self.sx(T1, size);
            self.f.i64_mul();
            self.f.local_tee(T4);
            self.f.u64_const(mask(size));
            self.f.i64_and();
            self.f.local_set(T2);
            self.sx(T2, size);
            self.f.local_get(T4);
            self.f.i64_ne();
        }
        self.overflow_flags(size);
    }

    /// The flags of a multiplication: the i32 overflow on the stack,
    /// the result's low part in T2.
    fn overflow_flags(&mut self, size: u8) {
        self.f.i64_extend_i32_u();
        self.f.i64_const(CF as i64 | OF as i64);
        self.f.i64_mul();
        self.f.local_set(T5);
        self.szp(size, T2);
        self.f.local_get(T5);
        self.f.i64_or();
        self.f.local_set(T5);
        self.put_status(STATUS, T5);
    }

    /// Pushes the signed high half of a * b (64 bits).
    fn mulhs(&mut self, a: u32, b: u32) {
        let f = &mut self.f;
        f.local_get(a);
        f.local_get(b);
        f.call(F_MULHU);
        f.local_get(a);
        f.i64_const(63);
        f.i64_shr_s();
        f.local_get(b);
        f.i64_and();
        f.i64_sub();
        f.local_get(b);
        f.i64_const(63);
        f.i64_shr_s();
        f.local_get(a);
        f.i64_and();
        f.i64_sub();
    }

    /// F6/F7: TEST, NOT, NEG, MUL, IMUL, DIV, IDIV.
    fn group3(&mut self, i: &Insn) -> T {
        let size = Self::bsize(i);
        let m = mask(size);
        match i.ext() {
            0 | 1 => {
                self.read_rm(i, size, T0);
                self.f.u64_const(i.imm & m);
                self.f.local_set(T1);
                self.logic_flags(size);
            }
            2 => {
                self.read_rm_for_write(i, size, T0);
                self.f.local_get(T0);
                self.f.u64_const(m);
                self.f.i64_xor();
                self.f.local_set(T2);
                self.write_rm(i, size, T2);
            }
            3 => {
                self.read_rm_for_write(i, size, T1);
                self.f.i64_const(0);
                self.f.local_get(T1);
                self.f.i64_sub();
                self.f.u64_const(m);
                self.f.i64_and();
                self.f.local_set(T2);
                self.write_rm(i, size, T2);
                self.f.i64_const(0);
                self.f.local_set(T0);
                self.set_lazy(FOpK::Sub, size, None);
            }
            4 | 5 => {
                let signed = i.ext() == 5;
                self.read_rm(i, size, T1);
                if size == 1 {
                    self.get(0, 1, true);
                    self.f.local_set(T0);
                } else {
                    self.get(0, size, true);
                    self.f.local_set(T0);
                }
                if size == 8 {
                    // T2 = low, T3 = high.
                    if signed {
                        self.mulhs(T0, T1);
                    } else {
                        self.f.local_get(T0);
                        self.f.local_get(T1);
                        self.f.call(F_MULHU);
                    }
                    self.f.local_set(T3);
                    self.f.local_get(T0);
                    self.f.local_get(T1);
                    self.f.i64_mul();
                    self.f.local_set(T2);
                    self.f.local_get(T2);
                    self.f.local_set(reg(0));
                    self.f.local_get(T3);
                    self.f.local_set(reg(2));
                    self.f.local_get(T3);
                    if signed {
                        self.f.local_get(T2);
                        self.f.i64_const(63);
                        self.f.i64_shr_s();
                        self.f.i64_ne();
                    } else {
                        self.f.i64_const(0);
                        self.f.i64_ne();
                    }
                } else {
                    let bits = i64::from(size) * 8;
                    if signed {
                        self.sx(T0, size);
                        self.sx(T1, size);
                    } else {
                        self.f.local_get(T0);
                        self.f.local_get(T1);
                    }
                    self.f.i64_mul();
                    self.f.local_set(T4); // the full product
                    self.f.local_get(T4);
                    self.f.u64_const(m);
                    self.f.i64_and();
                    self.f.local_set(T2);
                    self.f.local_get(T4);
                    self.f.i64_const(bits);
                    self.f.i64_shr_u();
                    self.f.u64_const(m);
                    self.f.i64_and();
                    self.f.local_set(T3);
                    if size == 1 {
                        self.f.local_get(T3);
                        self.f.i64_const(8);
                        self.f.i64_shl();
                        self.f.local_get(T2);
                        self.f.i64_or();
                        self.f.local_set(T5);
                        self.set(0, 2, true, T5);
                    } else {
                        self.set(0, size, true, T2);
                        self.set(2, size, true, T3);
                    }
                    if signed {
                        self.sx(T2, size);
                        self.f.local_get(T4);
                        self.f.i64_ne();
                    } else {
                        self.f.local_get(T3);
                        self.f.i64_const(0);
                        self.f.i64_ne();
                    }
                }
                self.overflow_flags(size);
            }
            _ => return self.divide(i, size),
        }
        Ok(Flow::Next)
    }

    /// DIV and IDIV: what fits a 64-bit division; any other case (a zero
    /// divisor, a quotient too wide, a 128-bit dividend) leaves the
    /// instruction to the interpreter, which raises #DE as it must.
    fn divide(&mut self, i: &Insn, size: u8) -> T {
        let signed = i.ext() == 7;
        let m = mask(size);
        let bits = i64::from(size) * 8;
        self.read_rm(i, size, T1); // the divisor
        // The dividend in T0.
        match size {
            1 => {
                self.f.local_get(reg(0));
                self.f.i64_const(0xffff);
                self.f.i64_and();
                self.f.local_set(T0);
                if signed {
                    self.sx(T0, 2);
                    self.f.local_set(T0);
                }
            }
            2 | 4 => {
                self.get(2, size, true);
                self.f.i64_const(bits);
                self.f.i64_shl();
                self.get(0, size, true);
                self.f.i64_or();
                self.f.local_set(T0);
                if signed && size == 2 {
                    self.sx(T0, 4);
                    self.f.local_set(T0);
                }
            }
            _ => {
                // RDX must be RAX's extension.
                self.f.local_get(reg(2));
                if signed {
                    self.f.local_get(reg(0));
                    self.f.i64_const(63);
                    self.f.i64_shr_s();
                } else {
                    self.f.i64_const(0);
                }
                self.f.i64_ne();
                self.f.if_();
                self.interp_here();
                self.f.end();
                self.f.local_get(reg(0));
                self.f.local_set(T0);
            }
        }
        // The divisor, sign-extended for IDIV, in T1; zero: #DE.
        if signed {
            self.sx(T1, size);
            self.f.local_set(T1);
        }
        self.f.local_get(T1);
        self.f.i64_eqz();
        if signed {
            // i64::MIN / -1 would trap in WebAssembly (and overflows).
            self.f.local_get(T1);
            self.f.i64_const(-1);
            self.f.i64_eq();
            self.f.local_get(T0);
            self.f.i64_const(i64::MIN);
            self.f.i64_eq();
            self.f.i32_and();
            self.f.i32_or();
        }
        self.f.if_();
        self.interp_here();
        self.f.end();
        self.f.local_get(T0);
        self.f.local_get(T1);
        if signed {
            self.f.i64_div_s()
        } else {
            self.f.i64_div_u()
        }
        self.f.local_set(T2);
        self.f.local_get(T0);
        self.f.local_get(T1);
        if signed {
            self.f.i64_rem_s()
        } else {
            self.f.i64_rem_u()
        }
        self.f.local_set(T3);
        // The quotient must fit.
        if size < 8 {
            if signed {
                self.f.local_get(T2);
                self.f.i64_const(-(1i64 << (bits - 1)));
                self.f.i64_lt_s();
                self.f.local_get(T2);
                self.f.i64_const((1i64 << (bits - 1)) - 1);
                self.f.i64_gt_s();
                self.f.i32_or();
            } else {
                self.f.local_get(T2);
                self.f.u64_const(m);
                self.f.i64_gt_u();
            }
            self.f.if_();
            self.interp_here();
            self.f.end();
        }
        if size == 1 {
            self.f.local_get(T3);
            self.f.i64_const(0xff);
            self.f.i64_and();
            self.f.i64_const(8);
            self.f.i64_shl();
            self.f.local_get(T2);
            self.f.i64_const(0xff);
            self.f.i64_and();
            self.f.i64_or();
            self.f.local_set(T4);
            self.set(0, 2, true, T4);
        } else {
            self.set(0, size, true, T2);
            self.set(2, size, true, T3);
        }
        Ok(Flow::Next)
    }

    /// FE/FF: INC, DEC, CALL, JMP, PUSH.
    fn group45(&mut self, i: &Insn) -> T {
        let ext = i.ext();
        if i.op == 0xfe && ext > 1 {
            return Err(Unsup);
        }
        match ext {
            0 | 1 => {
                let size = Self::bsize(i);
                self.cf();
                self.f.local_set(T3);
                self.read_rm_for_write(i, size, T0);
                self.f.local_get(T0);
                self.f.i64_const(1);
                if ext == 0 {
                    self.f.i64_add()
                } else {
                    self.f.i64_sub()
                }
                if size < 8 {
                    self.f.u64_const(mask(size));
                    self.f.i64_and();
                }
                self.f.local_set(T2);
                self.write_rm(i, size, T2);
                self.f.i64_const(1);
                self.f.local_set(T1);
                self.set_lazy(if ext == 0 { FOpK::Inc } else { FOpK::Dec }, size, Some(T3));
                Ok(Flow::Next)
            }
            2 | 4 => {
                self.read_rm(i, 8, T0);
                if ext == 2 {
                    self.f.u64_const(self.next);
                    self.f.local_set(T1);
                    self.push(T1);
                    let _ = self.enqueue(self.next);
                }
                self.k += 1;
                self.exit_to(exit::NEXT, Rip::Local(T0));
                self.k -= 1;
                Ok(Flow::Ended)
            }
            6 => {
                if i.osize64() != 8 {
                    return Err(Unsup);
                }
                self.read_rm(i, 8, T0);
                self.push(T0);
                Ok(Flow::Next)
            }
            _ => Err(Unsup),
        }
    }

    // ---- the 0F map --------------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn map0f(&mut self, i: &Insn) -> T {
        let op = i.op;
        let rex = i.rex != 0;
        match op {
            0x0d if i.mem.is_some() => {}
            0x18..=0x1f => {}
            0x40..=0x4f => {
                let size = i.osize();
                self.read_rm(i, size, T0);
                self.cond(op & 0xf);
                self.f.if_();
                self.set(i.reg(), size, rex, T0);
                if size == 4 {
                    self.f.else_();
                    let r = reg(i.reg());
                    self.f.local_get(r);
                    self.f.i64_const(0xffff_ffff);
                    self.f.i64_and();
                    self.f.local_set(r);
                }
                self.f.end();
            }
            0x80..=0x8f => {
                let target = self.next.wrapping_add(i.imm);
                self.jcc(op & 0xf, target);
                return Ok(Flow::Ended);
            }
            0x90..=0x9f => {
                self.cond(op & 0xf);
                self.f.i64_extend_i32_u();
                self.f.local_set(T0);
                self.probe_rm_write(i, 1);
                self.write_rm(i, 1, T0);
            }
            0xa3 | 0xab | 0xb3 | 0xbb | 0xba => return self.bit_test(i),
            0xb0 | 0xb1 => self.cmpxchg(i),
            0xc0 | 0xc1 => {
                // XADD: the old value to the source register, the sum to
                // r/m (a register r/m that is the source keeps the sum).
                let size = Self::bsize(i);
                self.get(i.reg(), size, rex);
                self.f.local_set(T1);
                self.read_rm_for_write(i, size, T0);
                self.f.local_get(T0);
                self.f.local_get(T1);
                self.f.i64_add();
                if size < 8 {
                    self.f.u64_const(mask(size));
                    self.f.i64_and();
                }
                self.f.local_set(T2);
                self.write_rm(i, size, T2);
                self.set(i.reg(), size, rex, T0);
                if i.mem.is_none() {
                    self.set(i.rm(), size, rex, T2);
                }
                self.set_lazy(FOpK::Add, size, None);
            }
            0xaf => {
                let size = i.osize();
                self.read_rm(i, size, T0);
                self.get(i.reg(), size, rex);
                self.f.local_set(T1);
                self.imul2(size);
                self.set(i.reg(), size, rex, T2);
            }
            0xb6 | 0xb7 | 0xbe | 0xbf => {
                let from = if op & 1 == 0 { 1 } else { 2 };
                self.read_rm(i, from, T0);
                if op >= 0xbe {
                    self.sx(T0, from);
                    self.f.local_set(T0);
                }
                self.set(i.reg(), i.osize(), rex, T0);
            }
            0xb8 if i.rep == 0xf3 => {
                let size = i.osize();
                self.read_rm(i, size, T0);
                self.f.local_get(T0);
                self.f.i64_eqz();
                self.f.i64_extend_i32_u();
                self.f.i64_const(6);
                self.f.i64_shl();
                self.f.local_set(T1);
                self.put_status(STATUS, T1);
                self.f.local_get(T0);
                self.f.i64_popcnt();
                self.f.local_set(T2);
                self.set(i.reg(), size, rex, T2);
            }
            0xbc | 0xbd => {
                let size = i.osize();
                self.read_rm(i, size, T0);
                self.f.local_get(T0);
                self.f.i64_eqz();
                self.f.if_();
                self.f.i64_const(ZF as i64);
                self.f.local_set(T1);
                self.put_status(ZF, T1);
                self.f.else_();
                self.f.i64_const(0);
                self.f.local_set(T1);
                self.put_status(STATUS, T1);
                if op == 0xbc {
                    self.f.local_get(T0);
                    self.f.i64_ctz();
                } else {
                    self.f.i64_const(63);
                    self.f.local_get(T0);
                    self.f.i64_clz();
                    self.f.i64_sub();
                }
                self.f.local_set(T2);
                self.set(i.reg(), size, rex, T2);
                self.f.end();
                self.known = Known::Op(FOpK::Bits, 8);
            }
            0xc8..=0xcf => {
                let r = reg(i.op_reg());
                let f = &mut self.f;
                if i.rex_w() {
                    f.local_get(r);
                    f.i64_const(8);
                    f.i64_shr_u();
                    f.u64_const(0x00ff_00ff_00ff_00ff);
                    f.i64_and();
                    f.local_get(r);
                    f.u64_const(0x00ff_00ff_00ff_00ff);
                    f.i64_and();
                    f.i64_const(8);
                    f.i64_shl();
                    f.i64_or();
                    f.local_set(T0);
                    f.local_get(T0);
                    f.i64_const(16);
                    f.i64_shr_u();
                    f.u64_const(0x0000_ffff_0000_ffff);
                    f.i64_and();
                    f.local_get(T0);
                    f.u64_const(0x0000_ffff_0000_ffff);
                    f.i64_and();
                    f.i64_const(16);
                    f.i64_shl();
                    f.i64_or();
                    f.i64_const(32);
                    f.i64_rotl();
                    f.local_set(r);
                } else {
                    f.local_get(r);
                    f.i32_wrap_i64();
                    f.local_set(H);
                    f.local_get(H);
                    f.i32_const(8);
                    f.i32_shr_u();
                    f.i32_const(0x00ff_00ff);
                    f.i32_and();
                    f.local_get(H);
                    f.i32_const(0x00ff_00ff);
                    f.i32_and();
                    f.i32_const(8);
                    f.i32_shl();
                    f.i32_or();
                    f.i32_const(16);
                    f.i32_rotl();
                    f.i64_extend_i32_u();
                    f.local_set(r);
                }
            }
            _ => return self.sse(i),
        }
        Ok(Flow::Next)
    }

    /// BT, BTS, BTR, BTC: as `x64emu`'s `bit_test`.
    fn bit_test(&mut self, i: &Insn) -> T {
        let size = i.osize();
        let bits = i64::from(size) * 8;
        let (kind, from_reg) = if i.op == 0xba {
            if i.ext() < 4 {
                return Err(Unsup);
            }
            (i.ext() - 4, false)
        } else {
            ((i.op >> 3) & 3, true)
        };
        // The offset in T3, the bit in T4.
        if from_reg {
            self.get(i.reg(), size, i.rex != 0);
        } else {
            self.f.u64_const(i.imm & 0xff);
        }
        self.f.local_set(T3);
        self.f.local_get(T3);
        self.f.i64_const(bits - 1);
        self.f.i64_and();
        self.f.local_set(T4);
        if i.mem.is_some() {
            self.ea(i, true);
            if from_reg {
                // A register offset reaches beyond the operand (signed).
                self.f.local_get(VA);
                self.sx(T3, size);
                self.f.i64_const(i64::from(bits.trailing_zeros()));
                self.f.i64_shr_s();
                self.f.i64_const(i64::from(size));
                self.f.i64_mul();
                self.f.i64_add();
                self.f.local_set(VA);
            }
            self.probe(size, kind != 0, H);
            if kind != 0 {
                self.rmw_load(size);
            } else {
                self.load_at(H, size);
            }
        } else {
            self.get(i.rm(), size, i.rex != 0);
        }
        self.f.local_set(T0);
        if kind != 0 {
            self.f.local_get(T0);
            self.f.i64_const(1);
            self.f.local_get(T4);
            self.f.i64_shl();
            match kind {
                1 => self.f.i64_or(),
                2 => {
                    self.f.i64_const(-1);
                    self.f.i64_xor();
                    self.f.i64_and();
                }
                _ => self.f.i64_xor(),
            }
            if size < 8 {
                self.f.u64_const(mask(size));
                self.f.i64_and();
            }
            self.f.local_set(T2);
            self.write_rm(i, size, T2);
        }
        self.f.local_get(T0);
        self.f.local_get(T4);
        self.f.i64_shr_u();
        self.f.i64_const(1);
        self.f.i64_and();
        self.f.local_set(T5);
        self.put_status(CF, T5);
        Ok(Flow::Next)
    }
}

// ---- the helpers ---------------------------------------------------------------------

const STATUS_LOCALS: [(u32, Val); 1] = [(2, Val::I64)];

/// `status(op, size, a, b, res, carry, bits) -> i64`: the six status
/// flags of a flags record, as `x64emu::flags::Flags::status`.
fn status_fn() -> Result<Vec<u8>, Oom> {
    const OP: u32 = 0;
    const SIZE: u32 = 1;
    const A: u32 = 2;
    const B: u32 = 3;
    const RES: u32 = 4;
    const CARRY: u32 = 5;
    const BITS: u32 = 6;
    const S: u32 = 7;
    const ZSP: u32 = 8;
    let mut f = Func::new();
    // Bits.
    f.local_get(OP);
    f.i32_eqz();
    f.if_();
    f.local_get(BITS);
    f.u64_const(STATUS);
    f.i64_and();
    f.return_();
    f.end();
    // s = 1 << (size * 8 - 1)
    f.i64_const(1);
    f.local_get(SIZE);
    f.i32_const(3);
    f.i32_shl();
    f.i32_const(1);
    f.i32_sub();
    f.i64_extend_i32_u();
    f.i64_shl();
    f.local_set(S);
    // zsp
    f.local_get(RES);
    f.i64_eqz();
    f.i64_extend_i32_u();
    f.i64_const(6);
    f.i64_shl();
    f.local_get(RES);
    f.local_get(S);
    f.i64_and();
    f.i64_const(0);
    f.i64_ne();
    f.i64_extend_i32_u();
    f.i64_const(7);
    f.i64_shl();
    f.i64_or();
    f.local_get(RES);
    f.i64_const(0xff);
    f.i64_and();
    f.i64_popcnt();
    f.i64_const(1);
    f.i64_and();
    f.i64_const(1);
    f.i64_xor();
    f.i64_const(2);
    f.i64_shl();
    f.i64_or();
    f.local_set(ZSP);
    // Logic.
    f.local_get(OP);
    f.i32_const(FOpK::Logic as i32);
    f.i32_eq();
    f.if_();
    f.local_get(ZSP);
    f.return_();
    f.end();
    // Add, Adc / Sub, Sbb.
    for (lo, hi) in [(FOpK::Add, FOpK::Adc), (FOpK::Sub, FOpK::Sbb)] {
        let add = lo == FOpK::Add;
        f.local_get(OP);
        f.i32_const(hi as i32);
        f.i32_le_u();
        f.if_();
        f.local_get(ZSP);
        // cf
        if add {
            f.local_get(RES);
            f.local_get(A);
        } else {
            f.local_get(A);
            f.local_get(B);
        }
        f.i64_lt_u();
        f.local_get(OP);
        f.i32_const(hi as i32);
        f.i32_eq();
        f.local_get(CARRY);
        f.i64_const(0);
        f.i64_ne();
        f.i32_and();
        if add {
            f.local_get(RES);
            f.local_get(A);
        } else {
            f.local_get(A);
            f.local_get(B);
        }
        f.i64_eq();
        f.i32_and();
        f.i32_or();
        f.i64_extend_i32_u();
        f.i64_or();
        // of
        if add {
            f.local_get(A);
            f.local_get(RES);
            f.i64_xor();
            f.local_get(B);
            f.local_get(RES);
            f.i64_xor();
        } else {
            f.local_get(A);
            f.local_get(B);
            f.i64_xor();
            f.local_get(A);
            f.local_get(RES);
            f.i64_xor();
        }
        f.i64_and();
        f.local_get(S);
        f.i64_and();
        f.i64_const(0);
        f.i64_ne();
        f.i64_extend_i32_u();
        f.i64_const(11);
        f.i64_shl();
        f.i64_or();
        // af
        f.local_get(A);
        f.local_get(B);
        f.i64_xor();
        f.local_get(RES);
        f.i64_xor();
        f.u64_const(AF);
        f.i64_and();
        f.i64_or();
        f.return_();
        f.end();
    }
    // Inc / Dec: zsp | carry | of | af.
    f.local_get(ZSP);
    f.local_get(CARRY);
    f.i64_or();
    f.local_get(OP);
    f.i32_const(FOpK::Inc as i32);
    f.i32_eq();
    f.if_val(Val::I64);
    f.local_get(RES);
    f.local_get(S);
    f.i64_eq();
    f.i64_extend_i32_u();
    f.i64_const(11);
    f.i64_shl();
    f.local_get(RES);
    f.i64_const(0xf);
    f.i64_and();
    f.i64_eqz();
    f.i64_extend_i32_u();
    f.i64_const(4);
    f.i64_shl();
    f.i64_or();
    f.else_();
    f.local_get(RES);
    f.local_get(S);
    f.i64_const(1);
    f.i64_sub();
    f.i64_eq();
    f.i64_extend_i32_u();
    f.i64_const(11);
    f.i64_shl();
    f.local_get(RES);
    f.i64_const(0xf);
    f.i64_and();
    f.i64_const(0xf);
    f.i64_eq();
    f.i64_extend_i32_u();
    f.i64_const(4);
    f.i64_shl();
    f.i64_or();
    f.end();
    f.i64_or();
    f.code.finish()
}

const MULHU_LOCALS: [(u32, Val); 1] = [(6, Val::I64)];

/// `mulhu(a, b) -> i64`: the high 64 bits of the unsigned 128-bit
/// product, from 32-bit halves.
fn mulhu_fn() -> Result<Vec<u8>, Oom> {
    const A: u32 = 0;
    const B: u32 = 1;
    const AL: u32 = 2;
    const AH: u32 = 3;
    const BL: u32 = 4;
    const BH: u32 = 5;
    const LH: u32 = 6;
    const HL: u32 = 7;
    let mut f = Func::new();
    for (src, lo, hi) in [(A, AL, AH), (B, BL, BH)] {
        f.local_get(src);
        f.i64_const(0xffff_ffff);
        f.i64_and();
        f.local_set(lo);
        f.local_get(src);
        f.i64_const(32);
        f.i64_shr_u();
        f.local_set(hi);
    }
    f.local_get(AL);
    f.local_get(BH);
    f.i64_mul();
    f.local_set(LH);
    f.local_get(AH);
    f.local_get(BL);
    f.i64_mul();
    f.local_set(HL);
    // hi = ah*bh + (lh >> 32) + (hl >> 32) + (((al*bl) >> 32 + lh_lo + hl_lo) >> 32)
    f.local_get(AH);
    f.local_get(BH);
    f.i64_mul();
    f.local_get(LH);
    f.i64_const(32);
    f.i64_shr_u();
    f.i64_add();
    f.local_get(HL);
    f.i64_const(32);
    f.i64_shr_u();
    f.i64_add();
    f.local_get(AL);
    f.local_get(BL);
    f.i64_mul();
    f.i64_const(32);
    f.i64_shr_u();
    f.local_get(LH);
    f.i64_const(0xffff_ffff);
    f.i64_and();
    f.i64_add();
    f.local_get(HL);
    f.i64_const(0xffff_ffff);
    f.i64_and();
    f.i64_add();
    f.i64_const(32);
    f.i64_shr_u();
    f.i64_add();
    f.code.finish()
}
