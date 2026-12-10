//! The x64 JIT's kernel side on aarch64 (ROADMAP XT step 2; ARCHITECTURE
//! "The x64 JIT on ARM64"): an x64 thread's code translated to A64 by
//! `x64jit` (safe Rust, at EL1) and run at EL0, in the process's own
//! tables, a block at a time.
//!
//! - **The code cache** (`Cache`, one per x64 address space, in its
//!   `UserSpace`): pages from `BASE` (`USER_END`: above every user
//!   mapping, inside TTBR0's 48 bits), execute-only at EL0
//!   (`Mapper::map_execute_only`), written only through their frames'
//!   HHDM alias and synced for instruction fetch (`cpu::sync_code`)
//!   before a block is recorded. A block whose guest code is written or
//!   remapped is dropped (retired: found no more, links into it undone)
//!   and its memory reused once no thread can be inside it (epochs:
//!   `reclaim`).
//! - **Chaining**: a block's direct exit is a NOP the first use makes a
//!   `B` to its target's entry (a CALL's, a B to its exit made a `BL`:
//!   `link`); an indirect one looks its rip up in the table at
//!   `TABLE_VA` (EL0 read-only) and lands on a block's checked entry or
//!   the miss stub (`chain` fills the slot), except a RET whose
//!   return-address stack entry holds (SP, in the TEB: `enter_frame`).
//!   Every block's entry takes its instructions from the budget in x28
//!   and leaves by BUDGET when it runs out.
//! - **A call into translated code** (`call`): the thread's x64
//!   registers go into a `TrapFrame` (`regs`' register map) which
//!   `entry`'s `gala_aarch64_jit_call` enters EL0 with, its own registers
//!   saved below the current stack pointer; the chain's exit (an `svc`
//!   of `regs::exit`, a data abort) saves its frame below them, which is
//!   how the vectors tell it (`is_call_frame`) and return it to the call.
//!   An IRQ taken in translated code is handled as any (the tick
//!   preempts it) but runs no user-return hook (the registers are
//!   mid-block): it marks the budget (`interrupted`), so the chain ends at
//!   its next block.
//! - **The loop** (`run`, the interpreter's `GuestSpace::run_translated`):
//!   the block at rip (translated on its first run), entered, its exit
//!   taken back into the interpreter's `Cpu`; what a block leaves to the
//!   interpreter runs there one instruction at a time; a system call or an
//!   exception goes back to the interpreter's loop, which hands it to the
//!   NT layer as it does its own; the user-return hook runs between
//!   budgets and after an IRQ, as for interpreted code.
//! - **32-bit code** (a WOW64 thread's, XT step 4): translated with
//!   `Options::m32`, its blocks keyed apart (`key_of`), its own lookup
//!   table (`slot_of`), FS's base in x15 and r8-r15 left in the `Cpu`
//!   (`enter_frame`, `leave_frame`); the far transfers between the modes
//!   are the interpreter's, so a chain never changes mode.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use ::x64jit::regs::{self, FlagState, exit};
use ::x64jit::translate::{self, Code, Link, MAX_LINKS, Options, Order, Point, Refused};
use x64emu::{Cpu, Exit};

use super::interrupts::{
    EC_DATA_ABORT_LOWER, EC_INSTRUCTION_ABORT_LOWER, EC_SVC64, TRAP_FRAME_SIZE, TrapFrame,
};
use super::paging::{UserMapper, alloc_table};
use super::syscall::{Gpr, UserRegs};
use crate::arch::user_space::SpaceLock;
use crate::arch::x64_interp::{Interpret, JitWork, KEY_HOT_PAGE, StoreLog, insn_key_in};
use crate::mm::PAGE_SIZE;
use crate::mm::frame::Frame;
use crate::mm::heap::TryVec;
use crate::mm::paging::USER_END;

/// The code cache's first page: just above the user half.
pub const BASE: u64 = USER_END;
/// The most pages a cache grows to (16 MiB of code).
const MAX_PAGES: usize = 4096;
/// The indirect-branch table (`regs::TABLE`): after the cache's most
/// pages, EL0 read-only (`Mapper::map_user_read_only`), written through
/// the HHDM.
const TABLE_VA: u64 = BASE + MAX_PAGES as u64 * PAGE_SIZE;
const TABLE_PAGES: usize = regs::TABLE_SLOTS * regs::TABLES * 8 / PAGE_SIZE as usize;
/// `Cache::by_rip`'s key of a 32-bit block (a WOW64 thread's 32-bit
/// code): its rip with this bit. The same rip in the two modes is two
/// blocks (the bytes decode otherwise), and a 64-bit rip never has it
/// (`find` leaves any at or above `USER_END` to the interpreter).
const M32_KEY: u64 = 1 << 63;

/// The cache's key of the block at `rip` in a mode.
const fn key_of(rip: u64, m32: bool) -> u64 {
    if m32 { rip | M32_KEY } else { rip }
}

/// The table's slot of a block (each mode has its table:
/// `regs::table_of`).
const fn slot_of(rip: u64, m32: bool) -> usize {
    regs::table_slot(rip) + if m32 { regs::TABLE_SLOTS } else { 0 }
}
const WORDS_PER_PAGE: usize = PAGE_SIZE as usize / 4;
/// The translator's buffers: a block's words and points.
const SCRATCH_WORDS: usize = 4096;
const MAX_INSNS: usize = 64;

const OFF: u8 = 0;
const ON: u8 = 1;
const DIFF: u8 = 2;
/// `x64jit=`: on (the default: translated, the interpreter for the
/// rest), off (the interpreter alone), or diff (blocks one at a time,
/// each also run by the interpreter on a shadow and compared: `Shadow`).
static MODE: AtomicU8 = AtomicU8::new(ON);

/// `x64jit=<on|off|diff>` from the command line.
pub fn set_mode(text: &str) {
    let mode = match text {
        "on" => ON,
        "off" => OFF,
        "diff" => DIFF,
        _ => {
            crate::warn!("x64jit: unknown mode {text:?} (on, off, diff); it stays on");
            return;
        }
    };
    MODE.store(mode, Ordering::Relaxed);
    crate::info!("x64jit: {text}");
}

fn enabled() -> bool {
    MODE.load(Ordering::Relaxed) != OFF
}

fn diffing() -> bool {
    MODE.load(Ordering::Relaxed) == DIFF
}

/// What runs an x64 or WOW64 process's code under `x64jit=`, as its
/// start line says it (`nt::process::announce_start`): translated (the
/// interpreter for what is not), the interpreter alone, or translated
/// and compared.
pub fn runs_code() -> &'static str {
    match MODE.load(Ordering::Relaxed) {
        OFF => "in the interpreter",
        DIFF => "translated by the JIT, compared with the interpreter",
        _ => "translated by the JIT",
    }
}

/// Whether the probe ran (once a boot).
static PROBED: AtomicBool = AtomicBool::new(false);
const PROBE_RIP: u64 = 0x5151;

/// The first time the JIT runs: a stub in the cache entered at EL0 the
/// way every block is and left by its `svc`, its registers checked (the
/// EL0 entry, the execute-only page, the exit's return to the call). A
/// mismatch stops the kernel: no translated code could run right.
fn probe(space: &SpaceLock) {
    if PROBED.swap(true, Ordering::Relaxed) {
        return;
    }
    let Some(va) = space.lock().jit_probe() else {
        crate::warn!("x64jit: no memory for the EL0 probe");
        return;
    };
    let cpu = Cpu { gpr: [41; 16], ..Cpu::default() };
    let mut frame = enter_frame(&cpu, va, MAX_INSNS as u64);
    call(&mut frame);
    let w = frame.user_regs().to_words();
    let (ec, imm) = (u64::from(frame.vector()), frame.error_code() & 0xffff);
    assert!(
        ec == EC_SVC64 && imm == u64::from(exit::NEXT) && w[0] == 42 && w[16] == PROBE_RIP,
        "x64jit: the EL0 probe at {va:#x} came back with {} (ESR class {ec:#x}, ISS {:#x}) at \
         {:#x}, x0 {:#x}, x16 {:#x}",
        super::interrupts::exception_name(frame.vector()),
        frame.error_code(),
        frame.ip(),
        w[0],
        w[16]
    );
    FP.store(fp_probe(), Ordering::Relaxed);
    let opt = options(false);
    crate::info!(
        "x64jit: EL0 probe: the stub at {va:#x} returned by svc #{imm:#x} (x0 41 -> 42); FlagM {}; \
         LSE {}; loads {}; SSE floating point {}",
        if opt.flagm { "yes" } else { "no (CFINV emulated)" },
        if opt.lse { "yes" } else { "no (LOCK interpreted)" },
        if opt.order == Order::Rcpc { "LDAPR" } else { "LDAR (no FEAT_LRCPC)" },
        if opt.fp { "translated" } else { "interpreted (the probe failed)" }
    );
}

/// The floating-point probe passed: SSE's floating point is translated
/// (`Options::fp`).
static FP: AtomicBool = AtomicBool::new(false);

unsafe extern "C" {
    fn gala_aarch64_fp_probe(out: *mut u64);
}

core::arch::global_asm!(
    r#"
    .arch_extension fp
    .arch_extension simd
    .global gala_aarch64_fp_probe
gala_aarch64_fp_probe:
    // FPCR.FZ, round to nearest. A denormal source (2^-149) is flushed
    // with IDC: 1.0 + it is 1.0 exactly.
    movz x9, #0x100, lsl #16
    msr fpcr, x9
    msr fpsr, xzr
    movz w9, #1
    fmov s16, w9
    fmov s17, #1.0
    fadd s18, s17, s16
    mrs x10, fpsr
    fmov w11, s18
    stp x10, x11, [x0]
    // A result tiny before rounding (2^-126 * 0.5) is flushed with UFC.
    msr fpsr, xzr
    movz w9, #0x80, lsl #16
    fmov s16, w9
    fmov s17, #0.5
    fmul s18, s16, s17
    mrs x10, fpsr
    fmov w11, s18
    stp x10, x11, [x0, #16]
    // Two QNaNs: the first, its payload kept, no flag.
    msr fpsr, xzr
    movz w9, #0x7fc0, lsl #16
    movk w9, #1
    fmov s16, w9
    movz w9, #0xffc0, lsl #16
    movk w9, #2
    fmov s17, w9
    fadd s18, s16, s17
    mrs x10, fpsr
    fmov w11, s18
    stp x10, x11, [x0, #32]
    // RMode: 1/3 toward minus infinity, inexact.
    movz x9, #0x180, lsl #16
    msr fpcr, x9
    msr fpsr, xzr
    fmov s16, #1.0
    fmov s17, #3.0
    fdiv s18, s16, s17
    mrs x10, fpsr
    fmov w11, s18
    stp x10, x11, [x0, #48]
    msr fpcr, xzr
    msr fpsr, xzr
    ret
"#
);

/// What SSE's translation on the processor's arithmetic relies on
/// (`x64jit::regs::fp`), checked once at EL1 at the first call: FZ
/// flushes a denormal source with IDC and a result tiny before rounding
/// with UFC, a pair of QNaNs gives the first, RMode rounds. If any does
/// not hold, SSE's floating point stays the interpreter's (said, with
/// what came back).
fn fp_probe() -> bool {
    let mut out = [0u64; 8];
    // SAFETY: writes the 64 bytes of `out`; clobbers V16-V18, FPCR and
    // FPSR, which are the thread's user state and scratch for an x64
    // thread (`run` sets FPCR, FPSR and V0-V15 before each call into
    // translated code); x9-x11 are caller-saved.
    unsafe { gala_aarch64_fp_probe(out.as_mut_ptr()) };
    use regs::fp::{IDC, IXC, UFC};
    // (the FPSR bits that must be set, those that must be clear, the
    // result): what the translation's check needs, no more (whether a
    // flush also sets IXC does not matter: it falls back either way).
    const ALL: u64 = 0x9f;
    let want = [
        (IDC, ALL & !IDC & !IXC, 0x3f80_0000),
        (UFC, 0, 0),
        (0, ALL, 0x7fc0_0001),
        (IXC, ALL & !IXC, 0x3eaa_aaaa),
    ];
    let ok = want.iter().enumerate().all(|(k, &(set, clear, value))| {
        out[2 * k] & set == set && out[2 * k] & clear == 0 && out[2 * k + 1] as u32 == value
    });
    if !ok {
        crate::warn!(
            "x64jit: the floating-point probe came back with (FPSR, result) {:#x?}, not {want:#x?}: \
             SSE's floating point is left to the interpreter",
            [(out[0], out[1]), (out[2], out[3]), (out[4], out[5]), (out[6], out[7])]
        );
    }
    ok
}

/// What the processor offers: FEAT_FlagM (ID_AA64ISAR0_EL1.TS: CFINV),
/// FEAT_LSE (ID_AA64ISAR0_EL1.Atomic 2: the atomics LOCK becomes),
/// FEAT_LRCPC (ID_AA64ISAR1_EL1.LRCPC: LDAPR, the loads TSO needs and no
/// more; else LDAR).
fn options(m32: bool) -> Options {
    let (isar0, isar1) = super::cpu::id_isar();
    let flagm = (isar0 >> 52) & 0xf != 0;
    let lse = (isar0 >> 20) & 0xf >= 2;
    let order = if (isar1 >> 20) & 0xf != 0 { Order::Rcpc } else { Order::Rcsc };
    // Chained except under `x64jit=diff`, which compares block by block.
    let fp = FP.load(Ordering::Relaxed);
    Options {
        flagm,
        max_insns: MAX_INSNS as u32,
        chain: !diffing(),
        lse,
        order,
        fp,
        liveness: true,
        ret_stack: true,
        m32,
    }
}

// ---- the code cache --------------------------------------------------------

/// `Cache::by_rip`'s mark of a rip whose first instruction the
/// translator leaves to the interpreter, with that instruction's
/// `insn_key` in the low bits (counted at each run: the `x64jit:` line's
/// most interpreted).
const INTERPRETED: u32 = 1 << 31;
/// Writes to a page's code (each dropping its translations) after which
/// the page is left to the interpreter: a page a program keeps writing
/// and running (data beside code, a JIT's patched stubs) would otherwise
/// be translated and dropped at every write. A named limit: such a page
/// stays interpreted until its mapping changes.
const HOT_WRITES: u32 = 8;
/// The most instructions `Cache::plain` remembers (past them, an
/// unaligned one is the interpreter's at each run, as before).
const MAX_PLAIN: usize = 4096;

/// A block's life: live (found by its rip), retired (dropped, its code
/// kept until every thread that may still run it has left translated
/// code: `Cache::reclaim`), free (its record and words reusable).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Live,
    Retired(u64),
    Free,
}

/// A block in the cache.
#[derive(Debug)]
struct Rec {
    rip: u64,
    /// 32-bit code's (`Options::m32`; keyed `key_of`).
    m32: bool,
    /// The guest bytes it was translated from: `[rip, rip + len)`.
    len: u32,
    /// Its first word (the checked entry the table holds), from `BASE`;
    /// where a direct branch enters, from there.
    host: u32,
    entry: u32,
    words: u32,
    insns: u32,
    points: Vec<Point>,
    /// The `insn_key` of the instruction it leaves to the interpreter
    /// (an INTERP exit), or 0.
    stop: u32,
    /// Its direct exits, and the block each is linked to (`NO_BLOCK`).
    links: [Option<(Link, u32)>; MAX_LINKS],
    state: State,
}

/// A link's or an entry's want of a block.
const NO_BLOCK: u32 = u32::MAX;

/// Why translations are dropped (the counts of the `x64jit:` line).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::arch) enum Why {
    /// The program (or the kernel for it) wrote to their code.
    Written,
    /// A page under them was unmapped, replaced, protected or moved.
    Mapping,
    /// NtFlushInstructionCache.
    Flush,
    /// The cache was full: everything dropped to make room.
    Full,
    /// An instruction in them took an alignment fault (`unaligned`).
    Unaligned,
}

/// What the cache did since a thread last took it into its `JitWork`
/// (invalidations happen in whatever thread changes the memory).
#[derive(Clone, Copy, Debug, Default)]
struct Pending {
    by_write: u64,
    by_mapping: u64,
    by_flush: u64,
    by_full: u64,
    by_unaligned: u64,
    hot: u64,
    reused: u64,
    unlinked: u64,
}

/// A space's translated code (`UserSpace::jit`).
pub struct Cache {
    /// The code pages, mapped from `BASE` in order (owned here: their
    /// leaves are borrowed, so the space's teardown leaves them).
    pages: Vec<Frame>,
    /// Words used from `BASE` (past them nothing was ever placed).
    used: usize,
    /// The indirect-branch table's frames (`TABLE_VA`), and the miss
    /// stub every empty slot holds (`svc NEXT`: x16 is the rip looked
    /// up), in words from `BASE`; never freed while the space lives.
    table: Vec<Frame>,
    miss: u32,
    /// (to, from, exit) of the links made, by the block they go to:
    /// what to undo when it is dropped.
    incoming: Vec<(u32, u32, u8)>,
    /// The slots `drop_range` retired (reserved for every block).
    dropped: Vec<u32>,
    /// Blocks by slot (`State`); a free slot is reused.
    blocks: Vec<Rec>,
    free_slots: Vec<u32>,
    /// (key, slot) of the live blocks and the interpreter's rips, by key
    /// (`key_of`: the rip, and the mode's bit; 64-bit code's first).
    by_rip: Vec<(u64, u32)>,
    /// (first word, slot) of the live and retired blocks, by word: what
    /// a host pc is in.
    by_host: Vec<(u32, u32)>,
    /// Free words below `used`: (first, count), by first, coalesced.
    holes: Vec<(u32, u32)>,
    /// Retired blocks not yet reclaimed.
    retired: u32,
    /// The epoch (`reclaim`) and how many threads entered translated code
    /// in an even and an odd one and have not left yet.
    epoch: u64,
    inside: [u32; 2],
    /// (page, writes that dropped its code), by page (`HOT_WRITES`).
    hot: Vec<(u64, u32)>,
    /// The keys (`key_of`) of the instructions that took an alignment
    /// fault (an unaligned ordered access or atomic), by key: translated
    /// with plain accesses from then on (`Code::plain`); at most
    /// `MAX_PLAIN`, kept while the space lives.
    plain: Vec<u64>,
    pending: Pending,
    scratch: Vec<u32>,
    scratch_points: Vec<Point>,
}

/// Where a thread goes on at a rip.
pub(in crate::arch) enum Found {
    /// Translated: entered at `va` (its direct entry), the thread
    /// counted inside translated code (in epoch parity `parity`) until it
    /// calls `Cache::left`.
    Block { va: u64, parity: u8, insns: u32 },
    /// The interpreter's: the instruction's `insn_key` (0 if not known).
    Interpret(u32),
}

/// What `Cache::left` tells of the block a chain left from (the one
/// holding the pc it stopped at), if it is one.
pub(in crate::arch) struct Left {
    pub rip: u64,
    pub insns: u32,
    /// The `insn_key` of the instruction its INTERP exit leaves to the
    /// interpreter, or 0.
    pub stop: u32,
    /// The guest instruction a fault's pc was in: its rip, its point, and
    /// the instructions of the block before it (the block subtracted all
    /// of its own from the budget at its entry).
    pub at: Option<(u64, Point, u32)>,
}

/// The guest's code as the translator reads it: from the pages the
/// program may execute (the software bit of an emulated space).
struct Fetch<'a> {
    mapper: &'a mut UserMapper,
    /// `Cache::plain`, and the mode of the block.
    plain: &'a [u64],
    m32: bool,
}

impl Code for Fetch<'_> {
    fn fetch(&mut self, rip: u64, buf: &mut [u8; 15]) -> usize {
        let mut n = 0;
        while n < buf.len() {
            let at = rip.wrapping_add(n as u64);
            if at >= USER_END {
                break;
            }
            let Some(t) = self.mapper.translate(at & !(PAGE_SIZE - 1)) else { break };
            if !(t.flags.user && t.flags.executable) {
                break;
            }
            let off = at & (PAGE_SIZE - 1);
            let take = ((PAGE_SIZE - off) as usize).min(buf.len() - n);
            let src = crate::mm::hhdm_offset() + t.phys + off;
            // SAFETY: `take` bytes of a frame the space maps (HHDM-mapped
            // RAM), read while the space's lock is held, so the frame is
            // not freed meanwhile; a program thread may write it at the
            // same time (the bytes are then whatever it wrote: the
            // processor's own fetch would see either).
            unsafe {
                core::ptr::copy_nonoverlapping(
                    core::ptr::with_exposed_provenance::<u8>(src as usize),
                    buf[n..].as_mut_ptr(),
                    take,
                )
            };
            n += take;
        }
        n
    }

    fn plain(&mut self, rip: u64) -> bool {
        self.plain.binary_search(&key_of(rip, self.m32)).is_ok()
    }
}

fn page_of(va: u64) -> u64 {
    va & !(PAGE_SIZE - 1)
}

impl Cache {
    pub const fn new() -> Self {
        Cache {
            pages: Vec::new(),
            used: 0,
            table: Vec::new(),
            miss: 0,
            incoming: Vec::new(),
            dropped: Vec::new(),
            blocks: Vec::new(),
            free_slots: Vec::new(),
            by_rip: Vec::new(),
            by_host: Vec::new(),
            holes: Vec::new(),
            retired: 0,
            epoch: 0,
            inside: [0; 2],
            hot: Vec::new(),
            plain: Vec::new(),
            pending: Pending {
                by_write: 0,
                by_mapping: 0,
                by_flush: 0,
                by_full: 0,
                by_unaligned: 0,
                hot: 0,
                reused: 0,
                unlinked: 0,
            },
            scratch: Vec::new(),
            scratch_points: Vec::new(),
        }
    }

    /// The block at `rip` in 32-bit code (`m32`) or 64-bit code,
    /// translated now if it is not yet (`guard`
    /// write-protects a page of its code first: `Mapper::guard_code_4k`
    /// and the TLB flush, which the caller owns).
    /// `from`: the `svc` of the NEXT exit that asks, whose direct exit
    /// is linked to the block found (or, a lookup's miss, the table's
    /// slot of `rip` filled).
    pub(in crate::arch) fn find(
        &mut self,
        mapper: &mut UserMapper,
        rip: u64,
        m32: bool,
        from: Option<u64>,
        work: &mut JitWork,
        guard: &mut dyn FnMut(&mut UserMapper, u64),
    ) -> Found {
        self.take_pending(work);
        // Not user code (the interpreter raises the fault), and never a
        // key of 32-bit code's.
        if rip >= USER_END {
            return Found::Interpret(0);
        }
        if self.is_hot(page_of(rip)) {
            return Found::Interpret(KEY_HOT_PAGE);
        }
        if !self.ready(mapper) {
            return Found::Interpret(0);
        }
        let index = match self.by_rip.binary_search_by_key(&key_of(rip, m32), |e| e.0) {
            Ok(i) => self.by_rip[i].1,
            Err(_) => match self.translate(mapper, rip, m32, work, guard) {
                Ok(index) => index,
                Err(key) => return Found::Interpret(key),
            },
        };
        if index & INTERPRETED != 0 {
            return Found::Interpret(index & !INTERPRETED);
        }
        if let Some(pc) = from {
            self.chain(pc, index, work);
        }
        let parity = (self.epoch & 1) as u8;
        self.inside[usize::from(parity)] += 1;
        let b = &self.blocks[index as usize];
        Found::Block { va: BASE + u64::from(b.host + b.entry) * 4, parity, insns: b.insns }
    }

    /// The NEXT exit at `pc` (its `svc`) went to block `to`: a direct
    /// exit of a live block is linked to it; any other is a lookup's
    /// miss, and the table's slot of its rip takes it.
    fn chain(&mut self, pc: u64, to: u32, work: &mut JitWork) {
        let word = pc.wrapping_sub(BASE) / 4;
        if let Some(from) = self.block_of(pc) {
            let b = &self.blocks[from as usize];
            let rel = word as u32 - b.host;
            if let Some(i) = b.links.iter().position(|l| l.is_some_and(|(l, _)| l.svc == rel)) {
                let t = &self.blocks[to as usize];
                if b.state == State::Live
                    && b.m32 == t.m32
                    && b.links[i].is_some_and(|(l, k)| k == NO_BLOCK && l.target == t.rip)
                {
                    self.link(from, i, to, work);
                }
                return;
            }
        }
        // The table's miss stub, or a block's check that missed.
        let t = &self.blocks[to as usize];
        self.set_slot(slot_of(t.rip, t.m32), BASE + u64::from(t.host) * 4);
        work.fills += 1;
    }

    /// Exit `i` of block `from` made a branch to block `to`'s entry (a
    /// NOP made a B, or a CALL's B to its exit a BL: one word, which the
    /// Arm ARM lets another processor run while it changes; a thread that
    /// ran the old word takes the exit, one that runs the new enters `to`,
    /// published before).
    fn link(&mut self, from: u32, i: usize, to: u32, work: &mut JitWork) {
        if self.incoming.try_reserve(1).is_err() {
            return;
        }
        let (Some((l, _)), t) = (self.blocks[from as usize].links[i], &self.blocks[to as usize])
        else {
            return;
        };
        let at = self.blocks[from as usize].host + l.patch;
        let target = t.host + t.entry;
        self.write_word(at as usize, l.linked(target as i32 - at as i32));
        self.blocks[from as usize].links[i] = Some((l, to));
        let k = self.incoming.partition_point(|e| e.0 <= to);
        let _ = self.incoming.try_insert(k, (to, from, i as u8));
        work.links += 1;
    }

    /// The links into the blocks `drop_range` retired undone (their
    /// sources' exits unlinked again), their own links undone too (a
    /// return-address stack's entry may still lead a thread inside to one
    /// of their exits, which must then leave by its `svc`, not run on into
    /// a block that may be dropped and stale), and the table's slots that
    /// held them emptied.
    fn unlink_dropped(&mut self) {
        let dropped = core::mem::take(&mut self.dropped);
        for &d in &dropped {
            for i in 0..MAX_LINKS {
                if let Some((l, to)) = self.blocks[d as usize].links[i]
                    && to != NO_BLOCK
                {
                    self.incoming.retain(|e| *e != (to, d, i as u8));
                    let at = self.blocks[d as usize].host + l.patch;
                    self.write_word(at as usize, l.unlinked);
                    self.blocks[d as usize].links[i] = Some((l, NO_BLOCK));
                }
            }
        }
        for &d in &dropped {
            let lo = self.incoming.partition_point(|e| e.0 < d);
            let hi = self.incoming.partition_point(|e| e.0 <= d);
            for k in lo..hi {
                let (_, from, i) = self.incoming[k];
                if let Some((l, _)) = self.blocks[from as usize].links[usize::from(i)] {
                    let at = self.blocks[from as usize].host + l.patch;
                    self.write_word(at as usize, l.unlinked);
                    self.blocks[from as usize].links[usize::from(i)] = Some((l, NO_BLOCK));
                    self.pending.unlinked += 1;
                }
            }
            self.incoming.drain(lo..hi);
            let b = &self.blocks[d as usize];
            let (slot, va) = (slot_of(b.rip, b.m32), BASE + u64::from(b.host) * 4);
            if self.slot(slot) == va {
                self.set_slot(slot, BASE + u64::from(self.miss) * 4);
            }
        }
        self.dropped = dropped;
        self.dropped.clear();
    }

    /// The thread counted inside translated code in parity `parity`
    /// (`find`) is out of it, stopped at `pc` (an exit's `svc`, a
    /// fault's instruction): the block that holds `pc`, with the guest
    /// instruction of a fault's pc.
    pub(in crate::arch) fn left(&mut self, parity: u8, pc: u64, fault: bool) -> Option<Left> {
        // Located before the thread is counted out: the block's record
        // lives on until then.
        let left = self.block_of(pc).map(|index| {
            let b = &self.blocks[index as usize];
            Left {
                rip: b.rip,
                insns: b.insns,
                stop: b.stop,
                at: if fault { self.locate(index, pc) } else { None },
            }
        });
        let slot = &mut self.inside[usize::from(parity)];
        *slot = slot.saturating_sub(1);
        self.reclaim();
        left
    }

    /// For `x64jit=diff`'s report: the block at `va` (its rip and guest
    /// length), its words copied into `out` (as many as fit).
    pub(in crate::arch) fn describe(&self, va: u64, out: &mut [u32]) -> Option<(u64, u32, usize)> {
        let b = &self.blocks[self.block_of(va)? as usize];
        let n = (b.words as usize).min(out.len());
        for (k, w) in out[..n].iter_mut().enumerate() {
            let at = b.host as usize + k;
            let src = crate::mm::hhdm_offset()
                + self.pages[at / WORDS_PER_PAGE].start()
                + (at % WORDS_PER_PAGE) as u64 * 4;
            // SAFETY: a word of a block in the cache's own frame
            // (HHDM-mapped RAM), read under the space's lock.
            *w = unsafe { core::ptr::with_exposed_provenance::<u32>(src as usize).read_volatile() };
        }
        Some((b.rip, b.len, n))
    }

    /// The block (live or retired) whose words hold `pc`.
    fn block_of(&self, pc: u64) -> Option<u32> {
        let word = u32::try_from(pc.checked_sub(BASE)? / 4).ok()?;
        let i = self.by_host.partition_point(|e| e.0 <= word).checked_sub(1)?;
        let index = self.by_host[i].1;
        let b = &self.blocks[index as usize];
        (word < b.host + b.words).then_some(index)
    }

    /// The miss stub and the table, made on first use: false without
    /// the memory (nothing is translated then).
    fn ready(&mut self, mapper: &mut UserMapper) -> bool {
        if self.table.len() == TABLE_PAGES {
            return true;
        }
        if !self.scratch_ready() || self.table.try_reserve_exact(TABLE_PAGES).is_err() {
            return false;
        }
        if self.used == 0 {
            self.scratch[0] = ::x64jit::a64::svc(exit::NEXT);
            let Some(at) = self.place(mapper, 1) else { return false };
            self.miss = at as u32;
        }
        while self.table.len() < TABLE_PAGES {
            let Some(frame) = crate::mm::allocate_frame(crate::mm::Use::UserPage) else {
                return false;
            };
            let va = TABLE_VA + self.table.len() as u64 * PAGE_SIZE;
            if let Err(e) = mapper.map_user_read_only(va, frame.start(), &mut alloc_table) {
                crate::warn!("x64jit: mapping the lookup table at {va:#x}: {e:?}");
                let _ = crate::mm::free_frame(frame);
                return false;
            }
            let _ = self.table.try_push(frame);
        }
        let miss = BASE + u64::from(self.miss) * 4;
        for slot in 0..regs::TABLE_SLOTS * regs::TABLES {
            self.set_slot(slot, miss);
        }
        true
    }

    /// The table's `slot`, through the HHDM.
    fn slot_ptr(&self, slot: usize) -> *mut u64 {
        let frame = &self.table[slot * 8 / PAGE_SIZE as usize];
        let at = crate::mm::hhdm_offset() + frame.start() + (slot * 8) as u64 % PAGE_SIZE;
        core::ptr::with_exposed_provenance_mut::<u64>(at as usize)
    }

    fn slot(&self, slot: usize) -> u64 {
        // SAFETY: an aligned word of the table's own frame (`ready`),
        // HHDM-mapped RAM; EL0 only reads it.
        unsafe { self.slot_ptr(slot).read_volatile() }
    }

    /// One aligned 64-bit store (single-copy atomic): a thread's lookup
    /// reads the old block or the new one, each still there (a dropped
    /// block's memory outlives every thread that may have read it).
    fn set_slot(&mut self, slot: usize, va: u64) {
        // SAFETY: as in `slot`.
        unsafe { self.slot_ptr(slot).write_volatile(va) }
    }

    /// Adds what the cache did meanwhile to `work`.
    fn take_pending(&mut self, work: &mut JitWork) {
        let p = core::mem::take(&mut self.pending);
        work.by_write += p.by_write;
        work.by_mapping += p.by_mapping;
        work.by_flush += p.by_flush;
        work.by_full += p.by_full;
        work.by_unaligned += p.by_unaligned;
        work.hot += p.hot;
        work.reused += p.reused;
        work.unlinked += p.unlinked;
    }

    fn is_hot(&self, page: u64) -> bool {
        !self.hot.is_empty()
            && self
                .hot
                .binary_search_by_key(&page, |e| e.0)
                .is_ok_and(|i| self.hot[i].1 >= HOT_WRITES)
    }

    /// Translates the block at `rip` into the cache: its index, or the
    /// `insn_key` of the instruction the interpreter runs (0 when the
    /// block could not be made for another reason).
    fn translate(
        &mut self,
        mapper: &mut UserMapper,
        rip: u64,
        m32: bool,
        work: &mut JitWork,
        guard: &mut dyn FnMut(&mut UserMapper, u64),
    ) -> Result<u32, u32> {
        if !self.scratch_ready() {
            work.no_room += 1;
            return Err(0);
        }
        // The pages its code may come from, write-protected before it is
        // read: a write from now on faults and drops the block. A block
        // starts its instructions on one page; its last may reach 14
        // bytes into the next.
        guard(mapper, page_of(rip));
        if rip & (PAGE_SIZE - 1) > PAGE_SIZE - 16 {
            guard(mapper, page_of(rip) + PAGE_SIZE);
        }
        let block = match translate::translate(
            &mut Fetch { mapper, plain: &self.plain, m32 },
            rip,
            &mut self.scratch,
            &mut self.scratch_points,
            options(m32),
        ) {
            Ok(b) => b,
            Err(Refused::Interpret(stop)) => {
                ledger_row(&stop, rip, m32);
                let key = insn_key_in(&stop.bytes, stop.len, m32);
                // Remembered: the interpreter runs it from now on (until
                // its page changes).
                if self.by_rip.try_reserve(1).is_ok() {
                    let k = key_of(rip, m32);
                    let at = self.by_rip.partition_point(|e| e.0 < k);
                    let _ = self.by_rip.try_insert(at, (k, INTERPRETED | key));
                }
                return Err(key);
            }
            // The interpreter raises the fault.
            Err(Refused::Fetch) => return Err(0),
            Err(Refused::NoRoom) => {
                crate::warn!("x64jit: no room to translate one instruction at {rip:#x}");
                work.no_room += 1;
                return Err(0);
            }
        };
        let stop = match &block.stop {
            Some(stop) => {
                let at = rip + u64::from(block.guest_len);
                ledger_row(stop, if m32 { at & 0xffff_ffff } else { at }, m32);
                insn_key_in(&stop.bytes, stop.len, m32)
            }
            None => 0,
        };
        // Room in the records first, so a failure leaves nothing half done.
        let insns = block.insns as usize;
        let mut points = Vec::new();
        if points.try_reserve_exact(insns).is_err()
            || self.blocks.try_reserve(1).is_err()
            || self.by_rip.try_reserve(1).is_err()
            || self.by_host.try_reserve(1).is_err()
            || self.dropped.try_reserve(self.blocks.len() + 1).is_err()
        {
            work.no_room += 1;
            return Err(0);
        }
        let start = match self.place(mapper, block.words) {
            Some(s) => s,
            None => {
                // Full: everything dropped; its words come back once no
                // thread can be running them (later translations).
                self.drop_all(Why::Full);
                work.no_room += 1;
                return Err(0);
            }
        };
        let _ = points.try_extend_from_slice(&self.scratch_points[..insns]);
        let rec = Rec {
            rip,
            m32,
            len: block.guest_len,
            host: start as u32,
            entry: block.entry,
            words: block.words as u32,
            insns: block.insns,
            points,
            stop,
            links: block.links.map(|l| l.map(|l| (l, NO_BLOCK))),
            state: State::Live,
        };
        let index = match self.free_slots.pop() {
            Some(i) => {
                self.blocks[i as usize] = rec;
                i
            }
            None => {
                // Reserved above.
                let _ = self.blocks.try_push(rec);
                (self.blocks.len() - 1) as u32
            }
        };
        let k = key_of(rip, m32);
        let at = self.by_rip.partition_point(|e| e.0 < k);
        let _ = self.by_rip.try_insert(at, (k, index));
        let at = self.by_host.partition_point(|e| e.0 < start as u32);
        let _ = self.by_host.try_insert(at, (start as u32, index));
        work.blocks += 1;
        work.translated += u64::from(block.insns);
        if m32 {
            work.blocks32 += 1;
        }
        work.words += block.words as u64;
        Ok(index)
    }

    /// Puts the scratch buffer's first `words` in the cache: where they
    /// start (in words from `BASE`), written and synced for instruction
    /// fetch; None if the cache is full or memory short.
    fn place(&mut self, mapper: &mut UserMapper, words: usize) -> Option<usize> {
        let start = match self.holes.iter().position(|h| h.1 as usize >= words) {
            Some(i) => {
                let (first, count) = self.holes[i];
                if count as usize == words {
                    self.holes.remove(i);
                } else {
                    self.holes[i] = (first + words as u32, count - words as u32);
                }
                self.pending.reused += words as u64;
                first as usize
            }
            None => {
                let end = self.used + words;
                if end > MAX_PAGES * WORDS_PER_PAGE {
                    return None;
                }
                if !self.grow(mapper, end.div_ceil(WORDS_PER_PAGE)) {
                    return None;
                }
                let start = self.used;
                self.used = end;
                start
            }
        };
        self.write_words(start, words);
        Some(start)
    }

    /// The scratch buffer's first `words` written at word `start` through
    /// the frames' HHDM alias, page by page, each piece synced for
    /// instruction fetch.
    fn write_words(&mut self, start: usize, words: usize) {
        let end = start + words;
        let mut at = start;
        while at < end {
            let page = at / WORDS_PER_PAGE;
            let off = at % WORDS_PER_PAGE;
            let take = (WORDS_PER_PAGE - off).min(end - at);
            let dst = crate::mm::hhdm_offset() + self.pages[page].start() + off as u64 * 4;
            let src = &self.scratch[at - start..at - start + take];
            // SAFETY: the frame is the cache's own (allocated by `grow`,
            // HHDM-mapped RAM); its words from `off` on hold no block that
            // any thread can run (never used, or reclaimed after every
            // thread that could run them left: `reclaim`), and a block is
            // recorded only after this write and its sync.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src.as_ptr(),
                    core::ptr::with_exposed_provenance_mut::<u32>(dst as usize),
                    take,
                )
            };
            super::cpu::sync_code(dst, take as u64 * 4);
            at += take;
        }
    }

    /// One word of a placed block rewritten (a link made or undone),
    /// through the HHDM, and synced for instruction fetch.
    fn write_word(&mut self, at: usize, word: u32) {
        let dst = crate::mm::hhdm_offset()
            + self.pages[at / WORDS_PER_PAGE].start()
            + (at % WORDS_PER_PAGE) as u64 * 4;
        // SAFETY: an aligned word of a block in the cache's own frame
        // (HHDM-mapped RAM): a single-copy atomic store, of a B, a BL or
        // a NOP over another of them, which a thread running that word
        // meanwhile may see either of (Arm ARM, concurrent modification
        // and execution of instructions).
        unsafe { core::ptr::with_exposed_provenance_mut::<u32>(dst as usize).write_volatile(word) };
        super::cpu::sync_code(dst, 4);
    }

    // ---- invalidation ----------------------------------------------------

    /// Drops the blocks made from guest bytes in `[lo, hi)` (and the
    /// interpreter's rips there), of either mode: they are found no more,
    /// their code is retired. Whether any was.
    fn drop_range(&mut self, lo: u64, hi: u64, why: Why) -> bool {
        // 64-bit code's keys, then (below 4 GiB) 32-bit code's.
        let wide = self.drop_keys(lo, hi.min(M32_KEY), 0);
        let narrow = if lo < 1 << 32 { self.drop_keys(lo, hi.min(1 << 33), M32_KEY) } else { None };
        if wide.is_none() && narrow.is_none() {
            return false;
        }
        let dropped = wide.unwrap_or(0) + narrow.unwrap_or(0);
        self.retired += dropped as u32;
        self.unlink_dropped();
        let p = &mut self.pending;
        *match why {
            Why::Written => &mut p.by_write,
            Why::Mapping => &mut p.by_mapping,
            Why::Flush => &mut p.by_flush,
            Why::Full => &mut p.by_full,
            Why::Unaligned => &mut p.by_unaligned,
        } += dropped;
        self.reclaim();
        dropped != 0
    }

    /// `drop_range`'s work on the keys `off` + `[lo, hi)` (one mode's):
    /// None if nothing was there, else the blocks retired (added to
    /// `dropped`).
    fn drop_keys(&mut self, lo: u64, hi: u64, off: u64) -> Option<u64> {
        // A block's instructions start on one page, its last may end 14
        // bytes into the next: blocks overlapping `lo` start after this.
        let from = lo.saturating_sub(PAGE_SIZE + 16);
        let first = self.by_rip.partition_point(|e| e.0 < from + off);
        let overlaps = |key: u64, slot: u32, blocks: &[Rec]| {
            let rip = key - off;
            if slot & INTERPRETED != 0 {
                return (lo..hi).contains(&rip);
            }
            let end = rip + u64::from(blocks[slot as usize].len.max(1));
            rip < hi && end > lo
        };
        let any = self.by_rip[first..]
            .iter()
            .take_while(|e| e.0 < hi + off)
            .any(|&(key, slot)| overlaps(key, slot, &self.blocks));
        if !any {
            return None;
        }
        let (blocks, epoch, list) = (&mut self.blocks, self.epoch, &mut self.dropped);
        let mut dropped = 0u64;
        self.by_rip.retain(|&(key, slot)| {
            if key < from + off || key >= hi + off || !overlaps(key, slot, blocks) {
                return true;
            }
            if slot & INTERPRETED == 0 {
                blocks[slot as usize].state = State::Retired(epoch);
                // Room for every block was reserved (`translate`).
                let _ = list.try_push(slot);
                dropped += 1;
            }
            false
        });
        Some(dropped)
    }

    /// Every block dropped (a full cache, NtFlushInstructionCache of
    /// everything).
    pub(in crate::arch) fn drop_all(&mut self, why: Why) {
        self.drop_range(0, u64::MAX, why);
    }

    /// The program (or the kernel for it) is about to write to `page`,
    /// whose code was write-protected for translations: they are dropped.
    /// A page written this way again and again is left to the
    /// interpreter (`HOT_WRITES`).
    pub(in crate::arch) fn page_written(&mut self, page: u64) {
        if !self.drop_range(page, page + PAGE_SIZE, Why::Written) {
            return;
        }
        let at = self.hot.partition_point(|e| e.0 < page);
        match self.hot.get_mut(at) {
            Some(e) if e.0 == page => {
                e.1 += 1;
                if e.1 == HOT_WRITES {
                    self.pending.hot += 1;
                    crate::info!(
                        "x64jit: the code at {page:#x} was written {HOT_WRITES} times while \
                         translated: interpreted from now on"
                    );
                }
            }
            // Without the memory to count, the page is just not counted.
            _ => {
                let _ = self.hot.try_insert(at, (page, 1));
            }
        }
    }

    /// The instruction at `rip` took an alignment fault (an unaligned
    /// ordered access or atomic, which LDAPR/LDAR/STLR and the LSE
    /// atomics refuse without FEAT_LSE2, or across 16 bytes with it): it
    /// is remembered and the blocks holding it dropped, so the next
    /// translation makes its loads and stores plain, with barriers
    /// (`x64jit::translate::Code::plain`). Once only: a LOCKed
    /// instruction stays an atomic, which faults again and is then the
    /// interpreter's each time (ARCHITECTURE's named limit).
    pub(in crate::arch) fn unaligned(&mut self, rip: u64, m32: bool) {
        let k = key_of(rip, m32);
        let Err(at) = self.plain.binary_search(&k) else { return };
        if self.plain.len() >= MAX_PLAIN || self.plain.try_insert(at, k).is_err() {
            return;
        }
        self.drop_range(rip, rip + 1, Why::Unaligned);
    }

    /// The mapping of `page` changed (unmapped, replaced, protected,
    /// moved): its blocks are dropped, and it is no longer hot.
    pub(in crate::arch) fn page_changed(&mut self, page: u64) {
        if self.by_rip.is_empty() && self.hot.is_empty() {
            return;
        }
        self.drop_range(page, page + PAGE_SIZE, Why::Mapping);
        if let Ok(i) = self.hot.binary_search_by_key(&page, |e| e.0) {
            self.hot.remove(i);
        }
    }

    /// NtFlushInstructionCache of `[base, base + len)` (`len` 0 or `base`
    /// 0: everything, as Windows' flush of a NULL range).
    pub(in crate::arch) fn flush(&mut self, base: u64, len: u64) {
        if base == 0 || len == 0 {
            self.drop_all(Why::Flush);
        } else {
            self.drop_range(base, base.saturating_add(len), Why::Flush);
        }
    }

    /// Frees what was retired before every thread inside translated code
    /// now entered: the epoch moves on when no thread is left inside from
    /// the one before it, and a block retired in epoch `e` is free from
    /// `e + 2` (every thread that could have found it has left).
    fn reclaim(&mut self) {
        if self.retired == 0 {
            return;
        }
        for _ in 0..2 {
            if self.inside[((self.epoch + 1) & 1) as usize] != 0 {
                break;
            }
            self.epoch += 1;
        }
        let epoch = self.epoch;
        let (blocks, holes, free_slots) = (&mut self.blocks, &mut self.holes, &mut self.free_slots);
        let mut freed = 0;
        self.by_host.retain(|&(host, slot)| {
            let b = &mut blocks[slot as usize];
            match b.state {
                State::Retired(e) if e + 2 <= epoch => {
                    // Without the memory to record them, the words and
                    // the record stay unused (counted as not reused).
                    if free_slots.try_reserve(1).is_ok() && add_hole(holes, host, b.words) {
                        b.state = State::Free;
                        b.points = Vec::new();
                        // Reserved above: cannot fail.
                        let _ = free_slots.try_push(slot);
                    } else {
                        b.state = State::Free;
                    }
                    freed += 1;
                    false
                }
                _ => true,
            }
        });
        self.retired -= freed;
    }

    /// The translator's buffers, allocated on first use.
    fn scratch_ready(&mut self) -> bool {
        if self.scratch.len() < SCRATCH_WORDS {
            if self.scratch.try_reserve_exact(SCRATCH_WORDS - self.scratch.len()).is_err() {
                return false;
            }
            self.scratch.resize(SCRATCH_WORDS, 0);
        }
        if self.scratch_points.len() < MAX_INSNS {
            if self.scratch_points.try_reserve_exact(MAX_INSNS).is_err() {
                return false;
            }
            self.scratch_points.resize(MAX_INSNS, Point::default());
        }
        true
    }

    /// A stub that adds 1 to x0, puts `PROBE_RIP` in x16 and exits by
    /// NEXT: where it starts (`probe`). Its words are never reused (no
    /// block holds them).
    pub(in crate::arch) fn place_probe(&mut self, mapper: &mut UserMapper) -> Option<u64> {
        use ::x64jit::a64::{W, add_imm, movz, svc};
        if !self.ready(mapper) || !self.blocks.is_empty() {
            return None;
        }
        let words = [
            add_imm(W::X64, regs::gpr(0), regs::gpr(0), 1),
            movz(W::X64, regs::RIP, PROBE_RIP as u32, 0),
            svc(exit::NEXT),
        ];
        self.scratch[..words.len()].copy_from_slice(&words);
        let start = self.place(mapper, words.len())?;
        Some(BASE + start as u64 * 4)
    }

    /// Maps code pages until there are `pages`.
    fn grow(&mut self, mapper: &mut UserMapper, pages: usize) -> bool {
        while self.pages.len() < pages {
            if self.pages.try_reserve(1).is_err() {
                return false;
            }
            let Some(frame) = crate::mm::allocate_frame(crate::mm::Use::UserPage) else {
                return false;
            };
            let va = BASE + self.pages.len() as u64 * PAGE_SIZE;
            if let Err(e) = mapper.map_execute_only(va, frame.start(), &mut alloc_table) {
                crate::warn!("x64jit: mapping a code page at {va:#x}: {e:?}");
                let _ = crate::mm::free_frame(frame);
                return false;
            }
            let _ = self.pages.try_push(frame);
        }
        true
    }

    /// The guest instruction the host instruction at `pc` belongs to, in
    /// block `index`: its rip, its point, and the instructions of the
    /// block before it.
    fn locate(&self, index: u32, pc: u64) -> Option<(u64, Point, u32)> {
        let b = self.blocks.get(index as usize)?;
        let word = (pc.checked_sub(BASE)? / 4).checked_sub(u64::from(b.host))?;
        if word >= u64::from(b.words) || b.state == State::Free {
            return None;
        }
        let p = *translate::locate(&b.points, word as u32)?;
        let before = b.points.partition_point(|q| q.host < p.host) as u32;
        Some((b.rip + u64::from(p.guest), p, before))
    }

    /// The block whose code holds `pc`, by its rip: what the state dump
    /// and the crash report name for a thread in translated code.
    pub fn guest_rip_of(&self, pc: u64) -> Option<u64> {
        self.locate(self.block_of(pc)?, pc).map(|(rip, _, _)| rip)
    }
}

/// Adds `[first, first + count)` to the free words, merged with its
/// neighbours: false without the memory for another entry.
fn add_hole(holes: &mut Vec<(u32, u32)>, first: u32, count: u32) -> bool {
    let at = holes.partition_point(|h| h.0 < first);
    let joins_before = at > 0 && holes[at - 1].0 + holes[at - 1].1 == first;
    let joins_after = at < holes.len() && first + count == holes[at].0;
    match (joins_before, joins_after) {
        (true, true) => {
            holes[at - 1].1 += count + holes[at].1;
            holes.remove(at);
        }
        (true, false) => holes[at - 1].1 += count,
        (false, true) => holes[at] = (first, count + holes[at].1),
        (false, false) => return holes.try_insert(at, (first, count)).is_ok(),
    }
    true
}

impl Default for Cache {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Cache {
    /// After the space's tables (`UserSpace`'s own drop runs first), so
    /// no CPU reaches the pages any more.
    fn drop(&mut self) {
        for frame in self.pages.drain(..).chain(self.table.drain(..)) {
            let _ = crate::mm::free_frame(frame);
        }
    }
}

/// A ledger row for an instruction a block leaves to the interpreter
/// (`x64jit 0f a2 interpreted`), counted per opcode as the interpreter's
/// own gaps are.
fn ledger_row(stop: &translate::Stop, rip: u64, m32: bool) {
    let mut name = [0u8; 40];
    let n = crate::arch::x64_interp::insn_name_in("x64jit", &stop.bytes, stop.len, m32, &mut name);
    crate::nt::ledger::record_user(&name[..n], "interpreted", rip);
}

// ---- calls into translated code ------------------------------------------

unsafe extern "C" {
    fn gala_aarch64_jit_call(frame: *mut TrapFrame);
}

/// Whether `frame`, taken from EL0, is an exit of translated code (saved
/// below a `call`'s registers, not at the top of the thread's kernel
/// stack where every other EL0 frame is).
pub(super) fn is_call_frame(frame: &TrapFrame) -> bool {
    let end = core::ptr::from_ref(frame).addr() as u64 + TRAP_FRAME_SIZE as u64;
    frame.from_user_mode() && end != super::percpu::kernel_stack()
}

/// The rip of the block the thread `frame` interrupted is running, if
/// it is in translated code (the tick's: the watchdog, the profiler, the
/// state dump name a guest rip, not the code cache's).
pub fn block_rip(frame: &TrapFrame) -> Option<u64> {
    if !is_call_frame(frame) {
        return None;
    }
    super::x64::interpreted()
}

/// Runs translated code at EL0 from `frame` until its first exit, whose
/// state `frame` holds on return. Interrupts are on before and after
/// (the tick preempts translated code as any user code).
fn call(frame: &mut TrapFrame) {
    // Interrupts off for the `eret` (the mask "on" for EL0).
    super::cpu::irq_exit();
    // SAFETY: `gala_aarch64_jit_call` saves the callee-saved registers on
    // this stack, enters EL0 with `frame` (an EL0t PSTATE, pc in this
    // thread's code cache, which its space maps execute-only: no EL1
    // state is reachable from it), and returns here with the exit's frame
    // copied into `frame` and those registers restored, as a function
    // call. The exception that leaves EL0 runs on this stack below the
    // saved registers (SP_EL1 at the `eret`), never above them.
    unsafe { gala_aarch64_jit_call(frame) };
    super::cpu::enable_interrupts();
}

unsafe extern "C" {
    fn gala_aarch64_xmm_in(xmm: *const u128);
    fn gala_aarch64_xmm_out(xmm: *mut u128);
}

core::arch::global_asm!(
    r#"
    .arch_extension fp
    .arch_extension simd
    .global gala_aarch64_xmm_in
gala_aarch64_xmm_in:
    ldp q0, q1, [x0, #0]
    ldp q2, q3, [x0, #32]
    ldp q4, q5, [x0, #64]
    ldp q6, q7, [x0, #96]
    ldp q8, q9, [x0, #128]
    ldp q10, q11, [x0, #160]
    ldp q12, q13, [x0, #192]
    ldp q14, q15, [x0, #224]
    ret
    .global gala_aarch64_xmm_out
gala_aarch64_xmm_out:
    stp q0, q1, [x0, #0]
    stp q2, q3, [x0, #32]
    stp q4, q5, [x0, #64]
    stp q6, q7, [x0, #96]
    stp q8, q9, [x0, #128]
    stp q10, q11, [x0, #160]
    stp q12, q13, [x0, #192]
    stp q14, q15, [x0, #224]
    ret
"#
);

/// V0-V15 = XMM0-XMM15, for translated code.
fn xmm_in(xmm: &[u128; 16]) {
    // SAFETY: reads the 256 bytes of `xmm`; writes only V0-V15, which the
    // soft-float kernel never uses and which are this thread's user
    // state (the context switch saves them).
    unsafe { gala_aarch64_xmm_in(xmm.as_ptr()) }
}

/// XMM0-XMM15 = V0-V15, after translated code.
fn xmm_out(xmm: &mut [u128; 16]) {
    // SAFETY: writes the 256 bytes of `xmm` from V0-V15.
    unsafe { gala_aarch64_xmm_out(xmm.as_mut_ptr()) }
}

/// FPCR and FPSR for translated code under `mxcsr` (`regs::fp`).
fn fp_in(mxcsr: u32) {
    let (fpcr, fpsr) = (regs::fp::fpcr(mxcsr), regs::fp::fpsr(mxcsr));
    // SAFETY: FPCR (S3_3_C4_C4_0) and FPSR (S3_3_C4_C4_1) are this
    // thread's user floating-point state, which the context switch saves
    // and restores with V0-V31; the soft-float kernel depends on neither.
    unsafe {
        core::arch::asm!(
            "msr s3_3_c4_c4_0, {0}",
            "msr s3_3_c4_c4_1, {1}",
            in(reg) fpcr,
            in(reg) fpsr,
            options(nomem, nostack, preserves_flags)
        )
    };
}

/// FPSR after translated code.
fn fpsr() -> u64 {
    let v: u64;
    // SAFETY: reads FPSR (S3_3_C4_C4_1), nothing else.
    unsafe {
        core::arch::asm!("mrs {0}, s3_3_c4_c4_1", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

/// The frame that enters a block at `va` with the thread's state, its
/// mode's lookup table and `budget` guest instructions for the chain. In
/// 32-bit code x15 is FS's base (`regs::FS32`, the 32-bit TEB): r8-r15
/// stay in `cpu`, which 32-bit code cannot name.
fn enter_frame(cpu: &Cpu, va: u64, budget: u64) -> TrapFrame {
    let mut w = [0u64; UserRegs::WORDS];
    w[..16].copy_from_slice(&cpu.gpr);
    let m32 = cpu.compat();
    if m32 {
        w[regs::FS32.0 as usize] = cpu.fs_base;
    }
    w[regs::TEB.0 as usize] = cpu.gs_base;
    w[regs::TABLE.0 as usize] = TABLE_VA + regs::table_of(m32);
    w[regs::BUDGET.0 as usize] = budget;
    w[regs::MXCSR.0 as usize] = u64::from(cpu.mxcsr);
    let f = regs::from_rflags(cpu.rflags());
    w[regs::OTHER.0 as usize] = f.other;
    w[regs::AF_SRC.0 as usize] = f.af_src;
    w[regs::PF_SRC.0 as usize] = f.pf_src;
    // sp the return-address stack's empty top in the thread's TEB
    // (`regs::RAS_BYTES`; page-aligned, so `RAS_ALIGN`-aligned): what an
    // earlier entry pushed is out of reach, so every entry a RET takes
    // was pushed while this thread has been inside translated code, whose
    // blocks' memory is not reused meanwhile (`Cache::reclaim`). pc the
    // block; PSTATE EL0t, interrupts unmasked, NZCV.
    let ras = (cpu.gs_base & !(PAGE_SIZE - 1)) + regs::RAS_TEB_TOP;
    (w[31], w[32], w[33]) = (ras, va, f.nzcv);
    TrapFrame::to_user(UserRegs::from_words(&w))
}

/// The thread's state from an exit's frame: x0-x15 (x0-x7 in 32-bit
/// code: `enter_frame`), and RFLAGS with C in x86's sense unless
/// `inverted`.
fn leave_frame(cpu: &mut Cpu, frame: &TrapFrame, inverted: bool) {
    let w = frame.user_regs().to_words();
    let n = if cpu.compat() { 8 } else { 16 };
    cpu.gpr[..n].copy_from_slice(&w[..n]);
    let s = FlagState {
        nzcv: w[33] & regs::NZCV,
        other: w[regs::OTHER.0 as usize],
        af_src: w[regs::AF_SRC.0 as usize],
        pf_src: w[regs::PF_SRC.0 as usize],
    };
    cpu.set_rflags(regs::to_rflags(&s, inverted));
}

/// ESR's data fault status codes (ISS.DFSC, Arm ARM D17): an alignment
/// fault, and the permission faults (levels 0-3; a translation fault is
/// "not present").
const DFSC_ALIGNMENT: u64 = 0b10_0001;
const ISS_WNR: u64 = 1 << 6;

fn is_permission_fault(dfsc: u64) -> bool {
    dfsc & 0b11_1100 == 0b00_1100
}

/// The interpreter's `GuestSpace::run_translated` on the aarch64 kernel
/// (the module's comment): None when the JIT is off. A chain of blocks
/// runs at EL0 until an exit the kernel must see, at most `budget` guest
/// instructions (x28, `regs::BUDGET`), and ends at its next block after
/// an IRQ (`interrupted`) so the user-return hook runs about every tick.
pub fn run(
    space: &SpaceLock,
    cpu: &mut Cpu,
    budget: u64,
    work: &mut JitWork,
    interpret: &mut Interpret<'_>,
) -> Option<Exit> {
    if !enabled() {
        return None;
    }
    probe(space);
    let mut left = budget;
    let chained = !diffing();
    // One instruction in the interpreter; an exit other than the budget's
    // ends the run.
    let one = |interpret: &mut Interpret<'_>, cpu: &mut Cpu, work: &mut JitWork, left: &mut u64| {
        work.interpreted += 1;
        *left = left.saturating_sub(1);
        match interpret(cpu, 1, None) {
            Exit::Budget => None,
            e => Some(e),
        }
    };
    // The `svc` of the NEXT exit the thread came out of: linked to (or
    // filling the table with) the block it goes to.
    let mut from = None;
    while left > 0 {
        // The mode (a WOW64 thread's 32-bit code or 64-bit code) is the
        // block's: a far transfer, which the interpreter runs, changes it
        // between blocks and the loop goes on in the other.
        let m32 = cpu.compat();
        // The trap flag: the interpreter traps after each instruction.
        if cpu.rflags() & x64emu::flags::TF != 0 {
            from = None;
            if let Some(e) = one(interpret, cpu, work, &mut left) {
                return Some(e);
            }
            continue;
        }
        let found = {
            let mut s = space.lock();
            s.jit_find(cpu.rip, m32, from.take(), work)
        };
        let (va, parity, insns) = match found {
            Found::Block { va, parity, insns } => (va, parity, insns),
            Found::Interpret(key) => {
                work.top.count(key, 1);
                if let Some(e) = one(interpret, cpu, work, &mut left) {
                    return Some(e);
                }
                continue;
            }
        };
        // At least a whole block: a chain always makes progress.
        let given = left.max(MAX_INSNS as u64);
        // `x64jit=diff`: the interpreter runs the block first, on a
        // shadow (the translated block's stores would be its loads).
        let shadow = if diffing() { Shadow::run(cpu, insns, interpret, work) } else { None };
        let mut frame = enter_frame(cpu, va, given);
        super::x64::running_block(cpu.rip);
        // XMM i is V i in translated code (`x64jit::translate`'s SSE):
        // loaded before, saved after, and FPCR/FPSR from MXCSR, which
        // x29 carries (LDMXCSR writes it, STMXCSR reads it) and whose PE
        // takes FPSR.IXC after (`regs::fp`). Nothing between uses them
        // (the kernel is soft-float; a context switch saves and restores
        // them with the thread). At a fault or a fallback x29 is the
        // MXCSR of the instructions before it: an LDMXCSR writes it last.
        xmm_in(&cpu.xmm);
        fp_in(cpu.mxcsr);
        call(&mut frame);
        let mxcsr = frame.user_regs().to_words()[regs::MXCSR.0 as usize] as u32;
        cpu.mxcsr = regs::fp::mxcsr_after(mxcsr, fpsr());
        xmm_out(&mut cpu.xmm);
        work.entries += 1;
        let ec = u64::from(frame.vector());
        // An exit's `svc` (the return address is after it), a fault's
        // instruction.
        let pc = if ec == EC_SVC64 { frame.ip().wrapping_sub(4) } else { frame.ip() };
        // An instruction the translation left to the interpreter at run
        // time (a floating-point operand the processor's arithmetic
        // differs on, a DIV that faults or needs 128 bits, an LDMXCSR of
        // a reserved bit): as a fault, at the instruction its `svc` is
        // in, nothing of it done.
        let fallback = ec == EC_SVC64 && (frame.error_code() & 0xffff) as u16 == exit::FALLBACK;
        let out = space.lock().jit_left(parity, pc, ec == EC_DATA_ABORT_LOWER || fallback);
        let rip = out.as_ref().map_or(cpu.rip, |o| o.rip);
        let w = frame.user_regs().to_words();
        let mut rest = w[regs::BUDGET.0 as usize];
        let marked = (rest as i64) < -((regs::MARK / 2) as i64);
        if marked {
            rest = rest.wrapping_add(regs::MARK);
        }
        // Guest instructions the chain retired: what it took of the
        // budget (a block takes its count at its entry); unchained, the
        // block's.
        let ran = if chained {
            let Some(ran) = given.checked_sub(rest) else {
                return Some(broken(cpu, &frame, rip, "a budget it could not have"));
            };
            ran
        } else {
            out.as_ref().map_or(0, |o| u64::from(o.insns))
        };
        let check = |cpu: &Cpu, exit: Exit, work: &mut JitWork| {
            if let Some(sh) = &shadow {
                sh.check(space, cpu, exit, va, work);
            }
        };
        match ec {
            EC_SVC64 if !fallback => {
                let imm = (frame.error_code() & 0xffff) as u16;
                leave_frame(cpu, &frame, false);
                cpu.rip = w[regs::RIP.0 as usize];
                work.retired += ran;
                if m32 {
                    work.retired32 += ran;
                }
                left = left.saturating_sub(ran);
                if marked {
                    work.irq_exits += 1;
                }
                match imm {
                    exit::NEXT => {
                        check(cpu, Exit::Budget, work);
                        if marked {
                            return Some(Exit::Budget);
                        }
                        from = Some(pc);
                    }
                    exit::BUDGET => {
                        if !marked {
                            work.budget_exits += 1;
                        }
                        return Some(Exit::Budget);
                    }
                    exit::INTERP => {
                        check(cpu, Exit::Budget, work);
                        work.top.count(out.as_ref().map_or(0, |o| o.stop), 1);
                        if let Some(e) = one(interpret, cpu, work, &mut left) {
                            return Some(e);
                        }
                        if marked {
                            return Some(Exit::Budget);
                        }
                    }
                    exit::SYSCALL => {
                        // As the interpreter's SYSCALL: rcx the rip after
                        // it, r11 the flags.
                        cpu.gpr[x64emu::cpu::RCX] = cpu.rip;
                        cpu.gpr[11] = cpu.rflags();
                        cpu.stats.syscalls += 1;
                        check(cpu, Exit::Syscall, work);
                        return Some(Exit::Syscall);
                    }
                    exit::EXC => {
                        cpu.stats.exceptions += 1;
                        let vector = w[regs::SCRATCH.0 as usize] as u8;
                        let e = Exit::Exception { vector, error: 0, cr2: None };
                        check(cpu, e, work);
                        return Some(e);
                    }
                    _ => {
                        return Some(broken(cpu, &frame, rip, "an exit it has no use for"));
                    }
                }
            }
            EC_DATA_ABORT_LOWER | EC_SVC64 => {
                let Some((at, point, before, insns)) =
                    out.and_then(|o| o.at.map(|(at, p, before)| (at, p, before, o.insns)))
                else {
                    let what = if fallback {
                        "a fallback outside its block"
                    } else {
                        "a data abort outside its block"
                    };
                    return Some(broken(cpu, &frame, rip, what));
                };
                // Its memory accesses come first: x0-x15 and the flags
                // are the instruction's starting state. Its block took
                // all its instructions at its entry: those from this one
                // on did not run.
                leave_frame(cpu, &frame, point.inverted);
                cpu.rip = at;
                let ran = ran.saturating_sub(u64::from(insns - before));
                work.retired += ran;
                if m32 {
                    work.retired32 += ran;
                }
                left = left.saturating_sub(ran.max(1));
                let iss = frame.error_code();
                let dfsc = iss & 0x3f;
                let write = iss & ISS_WNR != 0;
                let far = frame.fault_address();
                if fallback {
                    // Counted by opcode in the `x64jit:` line's "run most
                    // in the interpreter".
                    let mut bytes = [0u8; 15];
                    let key = match space.lock().read(at, &mut bytes) {
                        Ok(()) => insn_key_in(&bytes, 15, m32),
                        Err(_) => 0,
                    };
                    work.top.count(key, 1);
                } else if dfsc == DFSC_ALIGNMENT {
                    // An unaligned ordered access or atomic: translated
                    // again with plain accesses (`Cache::unaligned`).
                    work.unaligned += 1;
                    space.lock().jit_unaligned(at, m32);
                } else if write && is_permission_fault(dfsc) && space.lock().unguard_code(far) {
                    // A write to code the JIT holds translations of: they
                    // are dropped and the page writable again (`jit_wp`).
                } else {
                    work.faults += 1;
                }
                // The interpreter runs the instruction from its starting
                // state (the block it was in may be the one dropped) and
                // raises x86's fault if there is one: its error code and
                // address are x86's, which a data abort's are not always
                // (an atomic's read or write, the address an unaligned
                // plain access crossing into an unmapped page reports).
                if shadow.is_some() {
                    // The block stopped where the interpreter did not.
                    work.uncompared += 1;
                }
                if let Some(e) = one(interpret, cpu, work, &mut left) {
                    return Some(e);
                }
                if marked {
                    work.irq_exits += 1;
                    return Some(Exit::Budget);
                }
                continue;
            }
            EC_INSTRUCTION_ABORT_LOWER => {
                return Some(broken(cpu, &frame, rip, "an instruction abort"));
            }
            _ => return Some(broken(cpu, &frame, rip, "an exception it has no use for")),
        }
    }
    Some(Exit::Budget)
}

/// An IRQ taken in translated code (`interrupts::irq`, for a frame
/// `is_call_frame` tells): its budget marked (`regs::MARK`, once), so
/// the chain leaves at its next block's entry and `run` returns to the
/// interpreter's loop, which runs the user-return hook: APCs, suspension
/// and termination reach a thread looping in translated code within a
/// tick, as they reach an ARM64 thread.
pub(super) fn interrupted(frame: &mut TrapFrame) {
    let mut r = frame.user_regs();
    let budget = r.gpr(Gpr::X28);
    if (budget as i64) > -((regs::MARK / 2) as i64) {
        r.set_gpr(Gpr::X28, budget.wrapping_sub(regs::MARK));
        frame.set_user_regs(r);
    }
}

/// `x64jit=diff`: a block's run by the interpreter on a shadow (nothing
/// written, its stores logged), before the translated block runs.
struct Shadow {
    cpu: Cpu,
    exit: Exit,
    log: StoreLog,
}

/// Divergences reported at length in a boot (the rest are counted).
static REPORTED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
const REPORTS: u32 = 4;

/// What a block and its shadow disagreed on first.
#[derive(Clone, Copy)]
enum Diff {
    Exit,
    Reg(usize),
    Xmm(usize),
    Rip,
    Flags,
    Mxcsr,
    /// A byte the shadow stored: what memory holds (None: unreadable),
    /// what it stored.
    Store(u64, Option<u8>, u8),
}

impl Shadow {
    /// The interpreter's `insns` instructions from `cpu`; None (counted
    /// as not compared) in a process with more than one thread, whose
    /// other threads may change memory between the two runs.
    fn run(
        cpu: &Cpu,
        insns: u32,
        interpret: &mut Interpret<'_>,
        work: &mut JitWork,
    ) -> Option<Self> {
        if crate::nt::process::current().is_some_and(|p| p.thread_count() > 1) {
            work.uncompared += 1;
            return None;
        }
        let mut shadow = cpu.clone();
        let mut log = StoreLog::new();
        let exit = interpret(&mut shadow, u64::from(insns), Some(&mut log));
        Some(Shadow { cpu: shadow, exit, log })
    }

    /// The translated block's outcome (`cpu` after it, how it stopped)
    /// against the shadow's: the exit, registers, rip, RFLAGS, MXCSR, and each
    /// byte the shadow stored as memory now holds it.
    fn check(&self, space: &SpaceLock, cpu: &Cpu, exit: Exit, va: u64, work: &mut JitWork) {
        // A block that read KUSER_SHARED_DATA's clocks saw other times
        // than its shadow did (`StoreLog::clock`): nothing to compare.
        if self.log.full || self.log.clock {
            work.uncompared += 1;
            return;
        }
        work.compared += 1;
        let what = if exit != self.exit {
            Some(Diff::Exit)
        } else if let Some(r) = (0..16).find(|&r| cpu.gpr[r] != self.cpu.gpr[r]) {
            Some(Diff::Reg(r))
        } else if let Some(r) = (0..16).find(|&r| cpu.xmm[r] != self.cpu.xmm[r]) {
            Some(Diff::Xmm(r))
        } else if cpu.rip != self.cpu.rip {
            Some(Diff::Rip)
        } else if cpu.rflags() != self.cpu.rflags() {
            Some(Diff::Flags)
        } else if cpu.mxcsr != self.cpu.mxcsr {
            Some(Diff::Mxcsr)
        } else {
            let mut s = space.lock();
            let bytes = &self.log.bytes;
            // The last store to each byte.
            bytes.iter().enumerate().find_map(|(k, e)| {
                let (addr, want) = (e.addr, e.value);
                if bytes[k + 1..].iter().any(|later| later.addr == addr) {
                    return None;
                }
                let mut got = [0u8];
                match s.read(addr, &mut got) {
                    Ok(()) if got[0] == want => None,
                    Ok(()) => Some(Diff::Store(addr, Some(got[0]), want)),
                    Err(_) => Some(Diff::Store(addr, None, want)),
                }
            })
        };
        let Some(what) = what else { return };
        work.diverged += 1;
        if REPORTED.fetch_add(1, Ordering::Relaxed) < REPORTS {
            self.report(space, cpu, exit, va, what);
        }
    }

    /// The divergence said with what explains it: the difference, both
    /// sides' registers, the block's guest bytes and its host words.
    fn report(&self, space: &SpaceLock, cpu: &Cpu, exit: Exit, va: u64, what: Diff) {
        let mut words = [0u32; 160];
        let mut bytes = [0u8; 128];
        let (rip, len, n, got) = {
            let mut s = space.lock();
            let Some((rip, len, n)) = s.jit_describe(va, &mut words) else { return };
            let got = (len as usize).min(bytes.len());
            let got = if s.read(rip, &mut bytes[..got]).is_ok() { got } else { 0 };
            (rip, len, n, got)
        };
        let process = crate::nt::process::current();
        let name = process.as_ref().map_or("?", |p| p.name);
        match what {
            Diff::Exit => crate::warn!(
                "x64jit: diverged at {rip:#x} in {name}: the block stopped with {exit:?}, the \
                 interpreter with {:?}",
                self.exit
            ),
            Diff::Reg(r) => crate::warn!(
                "x64jit: diverged at {rip:#x} in {name}: register {r} translated {:#x}, \
                 interpreted {:#x}",
                cpu.gpr[r],
                self.cpu.gpr[r]
            ),
            Diff::Xmm(r) => crate::warn!(
                "x64jit: diverged at {rip:#x} in {name}: xmm{r} translated {:#034x}, \
                 interpreted {:#034x}",
                cpu.xmm[r],
                self.cpu.xmm[r]
            ),
            Diff::Rip => crate::warn!(
                "x64jit: diverged at {rip:#x} in {name}: rip translated {:#x}, interpreted {:#x}",
                cpu.rip,
                self.cpu.rip
            ),
            Diff::Flags => crate::warn!(
                "x64jit: diverged at {rip:#x} in {name}: rflags translated {:#x}, interpreted \
                 {:#x}",
                cpu.rflags(),
                self.cpu.rflags()
            ),
            Diff::Mxcsr => crate::warn!(
                "x64jit: diverged at {rip:#x} in {name}: mxcsr translated {:#x}, interpreted {:#x}",
                cpu.mxcsr,
                self.cpu.mxcsr
            ),
            Diff::Store(addr, got, want) => crate::warn!(
                "x64jit: diverged at {rip:#x} in {name}: the byte at {addr:#x} holds {got:x?} \
                 after the block, the interpreter stored {want:#x}"
            ),
        }
        crate::info!("x64jit: diverged at {rip:#x}: translated {}", Regs(cpu));
        crate::info!("x64jit: diverged at {rip:#x}: interpreted {}", Regs(&self.cpu));
        crate::info!(
            "x64jit: diverged at {rip:#x}: guest bytes ({len} in the block) {}",
            Hex(&bytes[..got])
        );
        crate::info!("x64jit: diverged at {rip:#x}: host words ({n}) {}", Words(&words[..n]));
    }
}

/// A thread's registers on one line.
struct Regs<'a>(&'a Cpu);

impl core::fmt::Display for Regs<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (r, v) in self.0.gpr.iter().enumerate() {
            write!(f, "r{r}={v:#x} ")?;
        }
        write!(f, "rip={:#x} rflags={:#x} mxcsr={:#x}", self.0.rip, self.0.rflags(), self.0.mxcsr)
    }
}

/// Bytes in hex.
struct Hex<'a>(&'a [u8]);

impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x} ")?;
        }
        Ok(())
    }
}

/// A64 words in hex.
struct Words<'a>(&'a [u32]);

impl core::fmt::Display for Words<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for w in self.0 {
            write!(f, "{w:08x} ")?;
        }
        Ok(())
    }
}

/// Translated code stopped in a way it never should (a translator bug):
/// said with everything that explains it, then #UD at the block's start
/// with the registers it stopped with (they may be mid-block).
fn broken(cpu: &mut Cpu, frame: &TrapFrame, rip: u64, what: &str) -> Exit {
    let process = crate::nt::process::current();
    crate::warn!(
        "x64jit: translated code of block {rip:#x} in {} stopped by {what}: {} (ESR class \
         {:#x}, ISS {:#x}) at {:#x}, FAR {:#x}; #UD delivered at {rip:#x}",
        process.as_ref().map_or("?", |p| p.name),
        super::interrupts::exception_name(frame.vector()),
        frame.vector(),
        frame.error_code(),
        frame.ip(),
        frame.fault_address(),
    );
    leave_frame(cpu, frame, false);
    cpu.rip = rip;
    cpu.stats.exceptions += 1;
    Exit::Exception { vector: x64emu::cpu::UD, error: 0, cr2: None }
}
