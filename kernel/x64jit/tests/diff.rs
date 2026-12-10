//! The translator against the interpreter and the processor (ARCHITECTURE
//! "The x64 JIT on ARM64"): translated code runs on the AArch64
//! simulator (`sim`) inside a harness that does what the kernel does at
//! each exit (the next block, the interpreter for an instruction left to
//! it or an unaligned ordered access, a fault mapped back through the
//! block's points), and its results must be the interpreter's
//! (`x64emu`), exactly: registers, RFLAGS, memory and how it stopped.
//!
//! - `native`: each translated instruction form, run natively on the
//!   x86-64 host (inline assembly on rax, rcx, rdx and RFLAGS, as
//!   x64emu's tests/native.rs), interpreted and translated, from the
//!   same random registers and flags (x86-64 hosts only).
//! - `random_programs`: random instruction streams (the translated forms
//!   and others the interpreter takes over) over memory with pointers
//!   into it, read-only and missing pages, from random states, with
//!   random block lengths: translated = interpreted, faults included.
//!
//! The `asm!` blocks are the one `unsafe` here, as in x64emu's oracle
//! (ARCHITECTURE "Safety boundary").

#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

mod sim;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use sim::{MemErr, Sim, SimMem, Stop};
use x64emu::cpu::{CS32, CS64};
use x64emu::flags::{AF, CF, DF, OF, PF, SF, STATUS, TF, ZF};
use x64emu::{Bus, Cpu, Exit, MemFault};
use x64jit::regs::{self, FlagState, exit};
use x64jit::translate::{self, Code, Options, Order, Point, Refused};

const PAGE: u64 = 0x1000;

#[derive(Clone)]
struct Page {
    bytes: Box<[u8; 4096]>,
    write: bool,
    exec: bool,
}

/// The guest's memory: pages with their permissions; and, as the
/// kernel's cache keeps them, the rips of the instructions that took an
/// alignment fault in translated code (`Code::plain`, `fixed`).
#[derive(Clone, Default)]
struct Guest {
    pages: BTreeMap<u64, Page>,
    plain: BTreeSet<u64>,
}

impl Guest {
    fn map(&mut self, at: u64, pages: u64, write: bool, exec: bool) {
        for k in 0..pages {
            self.pages.insert(at + k * PAGE, Page { bytes: Box::new([0; 4096]), write, exec });
        }
    }

    fn poke(&mut self, at: u64, data: &[u8]) {
        for (k, &b) in data.iter().enumerate() {
            let a = at + k as u64;
            self.pages.get_mut(&(a & !(PAGE - 1))).expect("mapped").bytes[(a % PAGE) as usize] = b;
        }
    }

    /// Every page's bytes are the same.
    fn same(&self, other: &Guest) -> Option<u64> {
        for (at, p) in &self.pages {
            if other.pages.get(at).map(|q| q.bytes[..] != p.bytes[..]).unwrap_or(true) {
                return Some(*at);
            }
        }
        None
    }

    /// The page of `addr` if `access` is allowed: Err(present).
    fn page(&mut self, addr: u64, write: bool, exec: bool) -> Result<&mut Page, bool> {
        match self.pages.get_mut(&(addr & !(PAGE - 1))) {
            None => Err(false),
            Some(p) if (write && !p.write) || (exec && !p.exec) => Err(true),
            Some(p) => Ok(p),
        }
    }
}

impl Bus for Guest {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        for (k, out) in buf.iter_mut().enumerate() {
            let a = addr.wrapping_add(k as u64);
            match self.page(a, false, false) {
                Ok(p) => *out = p.bytes[(a % PAGE) as usize],
                Err(present) => {
                    return Err(MemFault { addr: a, present, write: false, fetch: false });
                }
            }
        }
        Ok(())
    }
    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        for k in 0..data.len() {
            let a = addr.wrapping_add(k as u64);
            if let Err(present) = self.page(a, true, false) {
                return Err(MemFault { addr: a, present, write: true, fetch: false });
            }
        }
        for (k, &b) in data.iter().enumerate() {
            let a = addr.wrapping_add(k as u64);
            self.page(a, true, false).expect("checked").bytes[(a % PAGE) as usize] = b;
        }
        Ok(())
    }
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        let n = buf.len();
        for (k, out) in buf.iter_mut().enumerate() {
            let a = addr.wrapping_add(k as u64);
            match self.page(a, false, true) {
                Ok(p) => *out = p.bytes[(a % PAGE) as usize],
                Err(present) => {
                    return (k, Some(MemFault { addr: a, present, write: false, fetch: true }));
                }
            }
        }
        (n, None)
    }
    fn cmpxchg(
        &mut self,
        addr: u64,
        size: u8,
        expected: u128,
        new: u128,
    ) -> Result<u128, MemFault> {
        let n = usize::from(size);
        // Every page writable first, as the kernel's bus checks them.
        for k in 0..n {
            let a = addr.wrapping_add(k as u64);
            if let Err(present) = self.page(a, true, false) {
                return Err(MemFault { addr: a, present, write: true, fetch: false });
            }
        }
        let mut b = [0u8; 16];
        Bus::load(self, addr, &mut b[..n])?;
        let old = u128::from_le_bytes(b);
        if old == expected {
            Bus::store(self, addr, &new.to_le_bytes()[..n])?;
        }
        Ok(old)
    }
    fn rdtsc(&mut self) -> u64 {
        0x1234
    }
}

impl SimMem for Guest {
    fn load(&mut self, addr: u64, size: usize) -> Result<u64, MemErr> {
        let mut b = [0u8; 8];
        Bus::load(self, addr, &mut b[..size])
            .map_err(|f| if f.present { MemErr::Denied } else { MemErr::NotPresent })?;
        Ok(u64::from_le_bytes(b))
    }
    fn store(&mut self, addr: u64, size: usize, value: u64) -> Result<(), MemErr> {
        Bus::store(self, addr, &value.to_le_bytes()[..size])
            .map_err(|f| if f.present { MemErr::Denied } else { MemErr::NotPresent })
    }
}

impl Code for Guest {
    fn fetch(&mut self, rip: u64, buf: &mut [u8; 15]) -> usize {
        Bus::fetch(self, rip, buf).0
    }

    fn plain(&mut self, rip: u64) -> bool {
        self.plain.contains(&rip)
    }
}

/// An alignment fault at the instruction at `rip`, as the kernel takes
/// one (`jit::Cache::unaligned`): its rip remembered, and true (its
/// blocks to be dropped and translated again with plain accesses) the
/// first time; the next time it is the interpreter's as before (a
/// LOCKed access stays an atomic, which faults again).
fn fixed(guest: &mut Guest, rip: u64) -> bool {
    mutant() != Mutant::NoFixup && guest.plain.insert(rip)
}

/// An x64 thread's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    gpr: [u64; 16],
    rip: u64,
    rflags: u64,
    xmm: [u128; 16],
    mxcsr: u32,
    /// The code segment: `CS64`, or `CS32` (32-bit code, a WOW64
    /// thread's).
    cs: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Exit(Exit),
    Budget,
}

const GS_BASE: u64 = 0x2000_0800;
/// FS's base, 32-bit code's TEB32 (`regs::FS32` in its blocks).
const FS_BASE: u64 = 0x2000_1000;
/// MXCSR's default (every exception masked, round to nearest).
const MXCSR: u32 = 0x1f80;

fn cpu_of(s: &State) -> Cpu {
    let mut cpu = Cpu { gs_base: GS_BASE, fs_base: FS_BASE, cs: s.cs, ..Cpu::default() };
    cpu.gpr = s.gpr;
    cpu.rip = s.rip;
    cpu.set_rflags(s.rflags);
    cpu.xmm = s.xmm;
    cpu.mxcsr = s.mxcsr;
    cpu
}

fn state_of(cpu: &Cpu) -> State {
    State {
        gpr: cpu.gpr,
        rip: cpu.rip,
        rflags: cpu.rflags(),
        xmm: cpu.xmm,
        mxcsr: cpu.mxcsr,
        cs: cpu.cs,
    }
}

/// The interpreter alone.
fn interpret(s: &State, guest: &mut Guest, budget: u64) -> (State, End) {
    let mut cpu = cpu_of(s);
    // `x64emu::run` stops at a change of mode (the platform's choice);
    // the reference goes on in the other mode, as the kernel does.
    let mut e;
    loop {
        let (mode, before) = (cpu.cs, cpu.stats.retired);
        e = x64emu::run(&mut cpu, guest, budget - before.min(budget));
        if e != Exit::Budget || cpu.cs == mode || cpu.stats.retired >= budget {
            break;
        }
    }
    (state_of(&cpu), if e == Exit::Budget { End::Budget } else { End::Exit(e) })
}

/// What the harness counted.
#[derive(Default, Debug)]
struct Counts {
    blocks: u64,
    /// Guest instructions translated, and the host words they took
    /// (block exits included): the static expansion.
    translated: u64,
    words: u64,
    interpreted: u64,
    faults: u64,
    aligns: u64,
    /// Floating-point instructions the processor's arithmetic left to the
    /// interpreter (`exit::FALLBACK`).
    fallbacks: u64,
    /// Chained: links made, table slots filled, BUDGET exits, IRQs.
    links: u64,
    fills: u64,
    budgets: u64,
    irqs: u64,
    /// Chained: RETs that took the return-address stack's entry.
    predicted: u64,
    /// Host instructions run.
    executed: u64,
}

const HOST: u64 = 0x7000_0000_0000;

/// Ways the kernel's side of 32-bit code could be wrong, each of which
/// the comparisons must catch (`m32_mutations`): the harnesses below do
/// what the kernel does unless one is set (for this test's thread).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mutant {
    None,
    /// 32-bit code translated as 64-bit code.
    DecodeAs64,
    /// Blocks keyed by rip alone, not by mode too.
    KeyByRip,
    /// One indirect-branch table for both modes.
    OneTable,
    /// FS's base (x15) not the TEB32.
    WrongFsBase,
    /// x8-x15 taken back after a 32-bit block (the thread's r8-r15
    /// overwritten by FS's base).
    TakeR8R15,
    /// A processor that lets an unaligned ordered access or atomic
    /// through (`Sim::align_lax`): its alignment fault is what sends a
    /// straddling one to the interpreter (`accesses_across_4_gib`).
    AlignLax,
    /// No instruction retranslated with plain accesses after its
    /// alignment fault (`unaligned_fixups`).
    NoFixup,
}

thread_local! {
    static MUTANT: std::cell::Cell<Mutant> = const { std::cell::Cell::new(Mutant::None) };
}

fn mutant() -> Mutant {
    MUTANT.with(|m| m.get())
}

/// A block's key: its rip and its mode (as the kernel's `Cache`).
fn block_key(st: &State) -> (u64, u16) {
    (st.rip, if mutant() == Mutant::KeyByRip { 0 } else { st.cs })
}

/// The options of a block of the state's mode.
fn options_for(st: &State, opt: Options) -> Options {
    Options { m32: st.cs == CS32 && mutant() != Mutant::DecodeAs64, ..opt }
}

/// The simulator's registers at an entry into a block of the state's
/// mode: x0-x15 the thread's, but x15 FS's base in 32-bit code
/// (`regs::FS32`).
fn sim_in(sim: &mut Sim, st: &State) {
    sim.x[..16].copy_from_slice(&st.gpr);
    if st.cs == CS32 {
        sim.x[15] = if mutant() == Mutant::WrongFsBase { FS_BASE + 0x40 } else { FS_BASE };
    }
}

/// The thread's registers back from the simulator: x0-x7 alone after
/// 32-bit code (its r8-r15 were never the block's).
fn sim_out(sim: &Sim, st: &mut State) {
    let n = if st.cs == CS32 && mutant() != Mutant::TakeR8R15 { 8 } else { 16 };
    st.gpr[..n].copy_from_slice(&sim.x[..n]);
}

struct Translated {
    words: Vec<u32>,
    points: Vec<Point>,
    insns: u32,
}

/// Translated code on the simulator, with what the kernel does at its
/// exits; the interpreter for what is left to it.
fn jit(
    s: &State,
    guest: &mut Guest,
    opt: Options,
    budget: u64,
    counts: &mut Counts,
) -> (State, End) {
    let mut cache: HashMap<(u64, u16), Translated> = HashMap::new();
    let mut st = *s;
    let mut retired = 0;
    loop {
        if retired >= budget {
            return (st, End::Budget);
        }
        // TF set: the interpreter traps after each instruction.
        if st.rflags & TF != 0 {
            let (n, e) = interpret(&st, guest, 1);
            st = n;
            retired += 1;
            counts.interpreted += 1;
            if let End::Exit(e) = e {
                return (st, End::Exit(e));
            }
            continue;
        }
        #[allow(clippy::map_entry)] // the interpreter may run instead of an insert
        if !cache.contains_key(&block_key(&st)) {
            let mut words = vec![0u32; 4096];
            let mut points = vec![Point::default(); 64];
            let o = options_for(&st, opt);
            match translate::translate(guest, st.rip, &mut words, &mut points, o) {
                Ok(b) => {
                    words.truncate(b.words);
                    points.truncate(b.insns as usize);
                    counts.translated += u64::from(b.insns);
                    counts.words += b.words as u64;
                    cache.insert(block_key(&st), Translated { words, points, insns: b.insns });
                }
                Err(Refused::Interpret(_) | Refused::Fetch) => {
                    let (n, e) = interpret(&st, guest, 1);
                    st = n;
                    retired += 1;
                    counts.interpreted += 1;
                    if let End::Exit(e) = e {
                        return (st, End::Exit(e));
                    }
                    continue;
                }
                Err(Refused::NoRoom) => panic!("no room for one instruction at {:#x}", st.rip),
            }
        }
        let block = &cache[&block_key(&st)];
        counts.blocks += 1;
        let mut sim = Sim { align_lax: mutant() == Mutant::AlignLax, ..Sim::default() };
        sim_in(&mut sim, &st);
        sim.v[..16].copy_from_slice(&st.xmm);
        // Garbage in the temporaries: nothing may depend on them.
        for r in 22..31 {
            sim.x[r] = 0xdead_beef_0000_0000 | r as u64;
        }
        sim.x[16] = 0x5151;
        sim.x[17] = 0x7171;
        sim.x[18] = GS_BASE;
        let f = regs::from_rflags(st.rflags);
        (sim.nzcv, sim.x[19], sim.x[20], sim.x[21]) = (f.nzcv, f.other, f.af_src, f.pf_src);
        (sim.fpcr, sim.fpsr) = (regs::fp::fpcr(st.mxcsr), regs::fp::fpsr(st.mxcsr));
        sim.x[regs::MXCSR.0 as usize] = u64::from(st.mxcsr);
        sim.pc = HOST;
        let stop = sim.run(&block.words, HOST, guest, 100_000);
        sim_out(&sim, &mut st);
        st.xmm.copy_from_slice(&sim.v[..16]);
        st.mxcsr = regs::fp::mxcsr_after(sim.x[regs::MXCSR.0 as usize] as u32, sim.fpsr);
        let flags = |inverted| {
            regs::to_rflags(
                &FlagState {
                    nzcv: sim.nzcv,
                    other: sim.x[19],
                    af_src: sim.x[20],
                    pf_src: sim.x[21],
                },
                inverted,
            )
        };
        let point = |pc: u64| {
            let off = ((pc - HOST) / 4) as u32;
            *translate::locate(&block.points, off).expect("a fault inside a guest instruction")
        };
        match stop {
            Stop::Svc(exit::NEXT) => {
                retired += u64::from(block.insns);
                st.rip = sim.x[16];
                st.rflags = flags(false);
            }
            Stop::Svc(exit::INTERP) => {
                retired += u64::from(block.insns);
                st.rip = sim.x[16];
                st.rflags = flags(false);
                let (n, e) = interpret(&st, guest, 1);
                st = n;
                counts.interpreted += 1;
                if let End::Exit(e) = e {
                    return (st, End::Exit(e));
                }
            }
            Stop::Svc(exit::SYSCALL) => {
                st.rip = sim.x[16];
                st.rflags = flags(false);
                st.gpr[1] = st.rip;
                st.gpr[11] = st.rflags;
                return (st, End::Exit(Exit::Syscall));
            }
            Stop::Svc(exit::EXC) => {
                st.rip = sim.x[16];
                st.rflags = flags(false);
                return (
                    st,
                    End::Exit(Exit::Exception { vector: sim.x[17] as u8, error: 0, cr2: None }),
                );
            }
            // A data abort (an unaligned ordered access, a page fault), a
            // floating-point instruction's fallback: the interpreter runs
            // the instruction from its starting state, and raises x86's
            // fault if there is one.
            Stop::Fault { .. } | Stop::Align { .. } | Stop::Svc(exit::FALLBACK) => {
                let pc = match stop {
                    Stop::Align { pc, .. } => {
                        counts.aligns += 1;
                        pc
                    }
                    Stop::Fault { pc, .. } => {
                        counts.faults += 1;
                        pc
                    }
                    _ => {
                        counts.fallbacks += 1;
                        sim.pc - 4
                    }
                };
                let p = point(pc);
                st.rip = s_rip(&cache, &st, p);
                st.rflags = flags(p.inverted);
                if matches!(stop, Stop::Align { .. }) && fixed(guest, st.rip) {
                    cache.clear();
                }
                let (n, e) = interpret(&st, guest, 1);
                st = n;
                retired += 1;
                counts.interpreted += 1;
                if let End::Exit(e) = e {
                    return (st, End::Exit(e));
                }
            }
            other => panic!(
                "simulator stopped: {other:x?} in the block at {:#x}: {:08x?}",
                st.rip, block.words
            ),
        }
    }
}

/// How the chained harness runs a program.
#[derive(Clone, Copy)]
struct Run {
    /// Guest instructions in all.
    budget: u64,
    /// The most a chain may run (the kernel's budget between its
    /// user-return hooks).
    cap: u64,
    /// About how many host instructions between IRQs (0: none).
    irq: u64,
    /// Every empty slot of the table filled with the last block put in
    /// it: lookups of other rips must miss through its check.
    collide: bool,
}

/// Where the chained harness keeps the indirect-branch table (outside
/// the guest's pages, read through `Chained`'s memory).
const TABLE_VA: u64 = 0x7100_0000_0000;

/// The return-address stack's empty top (`regs::RAS_ALIGN`-aligned, the
/// entries below it outside the guest's pages: as the kernel's in the
/// TEB, translated code's alone).
const RAS_VA: u64 = 0x7200_0000_0000;

/// A block in the chained harness's cache.
struct CBlock {
    rip: u64,
    cs: u16,
    start: usize,
    entry: usize,
    insns: u32,
    points: Vec<Point>,
    links: [Option<translate::Link>; translate::MAX_LINKS],
}

/// The chained harness's code cache: one buffer at `HOST` (word 0 the
/// miss stub, `svc NEXT`), blocks appended, the table, the links made.
struct Chained {
    code: Vec<u32>,
    blocks: Vec<CBlock>,
    by_rip: HashMap<(u64, u16), Option<usize>>,
    /// The tables of both modes (`regs::TABLES`).
    table: Vec<u64>,
}

/// The first slot of the state's mode's table (`regs::table_of`).
fn table_base(st: &State) -> usize {
    if mutant() == Mutant::OneTable {
        return 0;
    }
    (regs::table_of(st.cs == CS32) / 8) as usize
}

/// The guest's memory with the table readable at `TABLE_VA` and the
/// return-address stack below `RAS_VA`.
struct WithTable<'a> {
    guest: &'a mut Guest,
    table: &'a [u64],
    ras: &'a mut [u64; (regs::RAS_BYTES / 8) as usize],
}

impl WithTable<'_> {
    fn ras_word(addr: u64, size: usize) -> Option<usize> {
        let lo = RAS_VA - regs::RAS_BYTES;
        (lo..RAS_VA).contains(&addr).then(|| {
            assert!(size == 8 && addr.is_multiple_of(8), "a stack access of {size} at {addr:#x}");
            ((addr - lo) / 8) as usize
        })
    }
}

impl SimMem for WithTable<'_> {
    fn load(&mut self, addr: u64, size: usize) -> Result<u64, MemErr> {
        let end = TABLE_VA + self.table.len() as u64 * 8;
        if (TABLE_VA..end).contains(&addr) {
            assert!(size == 8 && addr.is_multiple_of(8), "a table read of {size} at {addr:#x}");
            return Ok(self.table[((addr - TABLE_VA) / 8) as usize]);
        }
        if let Some(i) = Self::ras_word(addr, size) {
            return Ok(self.ras[i]);
        }
        SimMem::load(self.guest, addr, size)
    }
    fn store(&mut self, addr: u64, size: usize, value: u64) -> Result<(), MemErr> {
        if let Some(i) = Self::ras_word(addr, size) {
            self.ras[i] = value;
            return Ok(());
        }
        SimMem::store(self.guest, addr, size, value)
    }
}

impl Chained {
    fn new() -> Self {
        Chained {
            code: vec![a64_svc_next()],
            blocks: Vec::new(),
            by_rip: HashMap::new(),
            table: vec![HOST; regs::TABLE_SLOTS * regs::TABLES],
        }
    }

    /// The block at `rip`, translated now if need be (None: the
    /// interpreter's).
    fn find(
        &mut self,
        guest: &mut Guest,
        st: &State,
        opt: Options,
        counts: &mut Counts,
    ) -> Option<usize> {
        let rip = st.rip;
        if let Some(&b) = self.by_rip.get(&block_key(st)) {
            return b;
        }
        let mut words = vec![0u32; 4096];
        let mut points = vec![Point::default(); 64];
        let o = options_for(st, opt);
        let b = match translate::translate(guest, rip, &mut words, &mut points, o) {
            Ok(b) => b,
            Err(Refused::Interpret(_) | Refused::Fetch) => {
                self.by_rip.insert(block_key(st), None);
                return None;
            }
            Err(Refused::NoRoom) => panic!("no room for one instruction at {rip:#x}"),
        };
        counts.translated += u64::from(b.insns);
        counts.words += b.words as u64;
        let start = self.code.len();
        self.code.extend_from_slice(&words[..b.words]);
        points.truncate(b.insns as usize);
        self.blocks.push(CBlock {
            rip,
            cs: st.cs,
            start,
            entry: b.entry as usize,
            insns: b.insns,
            points,
            links: b.links,
        });
        self.by_rip.insert(block_key(st), Some(self.blocks.len() - 1));
        Some(self.blocks.len() - 1)
    }

    /// The block whose words hold `pc`.
    fn block_at(&self, pc: u64) -> usize {
        let word = ((pc - HOST) / 4) as usize;
        let i = self.blocks.partition_point(|b| b.start <= word);
        assert!(i > 0, "pc {pc:#x} before every block");
        i - 1
    }
}

fn a64_svc_next() -> u32 {
    x64jit::a64::svc(exit::NEXT)
}

/// Translated code chained on the simulator, as the kernel runs it
/// (ROADMAP XT step 2's step 8): a direct exit linked to its target on
/// its first use, an indirect one's miss filling the table, the budget in
/// x28, IRQs marking it (`Run`).
fn jit_chained(
    s: &State,
    guest: &mut Guest,
    opt: Options,
    run: Run,
    counts: &mut Counts,
) -> (State, End) {
    let Run { budget, cap, irq, collide } = run;
    let mut c = Chained::new();
    // Kept from one entry to the next, as the TEB's: an entry's empty
    // stack must not reach what an earlier one left.
    let mut ras = [0x5a5a_5a5a_5a5a_5a5au64; (regs::RAS_BYTES / 8) as usize];
    let mut st = *s;
    let mut retired = 0;
    // Host instructions to the next IRQ: `irq` plus a varying part, so a
    // chain the IRQ ends at its first block runs further the next time.
    let mut to_irq = irq;
    let mut seed = irq | 1;
    loop {
        if retired >= budget {
            return (st, End::Budget);
        }
        if st.rflags & TF != 0 {
            let (n, e) = interpret(&st, guest, 1);
            st = n;
            retired += 1;
            counts.interpreted += 1;
            if let End::Exit(e) = e {
                return (st, End::Exit(e));
            }
            continue;
        }
        let Some(first) = c.find(guest, &st, opt, counts) else {
            let (n, e) = interpret(&st, guest, 1);
            st = n;
            retired += 1;
            counts.interpreted += 1;
            if let End::Exit(e) = e {
                return (st, End::Exit(e));
            }
            continue;
        };
        counts.blocks += 1;
        let mut sim = Sim { align_lax: mutant() == Mutant::AlignLax, ..Sim::default() };
        sim_in(&mut sim, &st);
        sim.v[..16].copy_from_slice(&st.xmm);
        for r in 22..31 {
            sim.x[r] = 0xdead_beef_0000_0000 | r as u64;
        }
        sim.x[16] = 0x5151;
        sim.x[17] = 0x7171;
        sim.x[18] = GS_BASE;
        let f = regs::from_rflags(st.rflags);
        (sim.nzcv, sim.x[19], sim.x[20], sim.x[21]) = (f.nzcv, f.other, f.af_src, f.pf_src);
        sim.x[27] = TABLE_VA + table_base(&st) as u64 * 8;
        sim.sp = RAS_VA;
        let given = (budget - retired).min(cap).max(64);
        sim.x[28] = given;
        (sim.fpcr, sim.fpsr) = (regs::fp::fpcr(st.mxcsr), regs::fp::fpsr(st.mxcsr));
        sim.x[regs::MXCSR.0 as usize] = u64::from(st.mxcsr);
        sim.pc = HOST + (c.blocks[first].start + c.blocks[first].entry) as u64 * 4;
        let stop = loop {
            let mut mem = WithTable { guest, table: &c.table, ras: &mut ras };
            let before = sim.retired;
            let stop = sim.run(&c.code, HOST, &mut mem, if irq == 0 { 1_000_000 } else { to_irq });
            if irq == 0 {
                break stop;
            }
            if stop == Stop::Limit {
                // An IRQ: the kernel marks the budget (once).
                if (sim.x[28] as i64) > -((regs::MARK / 2) as i64) {
                    sim.x[28] = sim.x[28].wrapping_sub(regs::MARK);
                }
                counts.irqs += 1;
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                to_irq = irq + (seed >> 33) % 512;
                continue;
            }
            to_irq = to_irq.saturating_sub(sim.retired - before).max(1);
            break stop;
        };
        let mut left = sim.x[28];
        if (left as i64) < -((regs::MARK / 2) as i64) {
            left = left.wrapping_add(regs::MARK);
        }
        assert!((left as i64) >= 0 && left <= given, "budget {given} came back as {left:#x}");
        let ran = given - left;
        counts.predicted += sim.rets;
        counts.executed += sim.retired;
        sim_out(&sim, &mut st);
        st.xmm.copy_from_slice(&sim.v[..16]);
        st.mxcsr = regs::fp::mxcsr_after(sim.x[regs::MXCSR.0 as usize] as u32, sim.fpsr);
        let flags = |inverted| {
            regs::to_rflags(
                &FlagState {
                    nzcv: sim.nzcv,
                    other: sim.x[19],
                    af_src: sim.x[20],
                    pf_src: sim.x[21],
                },
                inverted,
            )
        };
        // The block a pc is in, the point of a fault there, and the
        // instructions of that block not run.
        let fault_point = |pc: u64| {
            let b = &c.blocks[c.block_at(pc)];
            let off = ((pc - HOST) / 4) as usize - b.start;
            let p = *translate::locate(&b.points, off as u32)
                .expect("a fault inside a guest instruction");
            let before = b.points.partition_point(|q| q.host < p.host) as u64;
            (b.rip + u64::from(p.guest), p, u64::from(b.insns) - before)
        };
        match stop {
            Stop::Svc(exit::NEXT) => {
                retired += ran;
                st.rip = sim.x[16];
                st.rflags = flags(false);
                // The exit's svc: a direct exit's (link it), else a miss
                // of the table (fill its slot).
                let word = ((sim.pc - 4 - HOST) / 4) as usize;
                let from = (word > 0).then(|| c.block_at(sim.pc - 4));
                let link = from.and_then(|b| {
                    let blk = &c.blocks[b];
                    (0..translate::MAX_LINKS)
                        .find(|&i| blk.links[i].is_some_and(|l| blk.start + l.svc as usize == word))
                        .map(|i| (b, i))
                });
                if let Some(t) = c.find(guest, &st, opt, counts) {
                    let target = c.blocks[t].start + c.blocks[t].entry;
                    match link {
                        Some((b, i)) => {
                            let l = c.blocks[b].links[i].expect("found");
                            assert_eq!(l.target, st.rip, "a link's target");
                            assert_eq!(c.blocks[b].cs, st.cs, "a link within one mode");
                            let at = c.blocks[b].start + l.patch as usize;
                            assert_eq!(c.code[at], l.unlinked, "an unlinked exit");
                            c.code[at] = l.linked(target as i32 - at as i32);
                            counts.links += 1;
                        }
                        None => {
                            let at = HOST + c.blocks[t].start as u64 * 4;
                            let base = table_base(&st);
                            c.table[base + regs::table_slot(st.rip)] = at;
                            counts.fills += 1;
                            if collide {
                                // Collisions: every empty slot of the
                                // mode's table leads to this block, whose
                                // check must send any other rip to the
                                // miss.
                                let table = &mut c.table[base..base + regs::TABLE_SLOTS];
                                for slot in table.iter_mut().filter(|e| **e == HOST) {
                                    *slot = at;
                                }
                            }
                        }
                    }
                }
            }
            Stop::Svc(exit::BUDGET) => {
                retired += ran;
                st.rip = sim.x[16];
                st.rflags = flags(false);
                counts.budgets += 1;
            }
            Stop::Svc(exit::INTERP) => {
                retired += ran;
                st.rip = sim.x[16];
                st.rflags = flags(false);
                let (n, e) = interpret(&st, guest, 1);
                st = n;
                counts.interpreted += 1;
                if let End::Exit(e) = e {
                    return (st, End::Exit(e));
                }
            }
            Stop::Svc(exit::SYSCALL) => {
                st.rip = sim.x[16];
                st.rflags = flags(false);
                st.gpr[1] = st.rip;
                st.gpr[11] = st.rflags;
                return (st, End::Exit(Exit::Syscall));
            }
            Stop::Svc(exit::EXC) => {
                st.rip = sim.x[16];
                st.rflags = flags(false);
                return (
                    st,
                    End::Exit(Exit::Exception { vector: sim.x[17] as u8, error: 0, cr2: None }),
                );
            }
            // As in `jit`: the interpreter's.
            Stop::Fault { .. } | Stop::Align { .. } | Stop::Svc(exit::FALLBACK) => {
                let pc = match stop {
                    Stop::Align { pc, .. } => {
                        counts.aligns += 1;
                        pc
                    }
                    Stop::Fault { pc, .. } => {
                        counts.faults += 1;
                        pc
                    }
                    _ => {
                        counts.fallbacks += 1;
                        sim.pc - 4
                    }
                };
                let (rip, p, not_run) = fault_point(pc);
                retired += ran - not_run;
                st.rip = rip;
                st.rflags = flags(p.inverted);
                // Every block dropped (the next entry's return-address
                // stack is empty: nothing reaches the old code).
                if matches!(stop, Stop::Align { .. }) && fixed(guest, rip) {
                    c = Chained::new();
                }
                let (n, e) = interpret(&st, guest, 1);
                st = n;
                retired += 1;
                counts.interpreted += 1;
                if let End::Exit(e) = e {
                    return (st, End::Exit(e));
                }
            }
            other => {
                panic!("simulator stopped: {other:x?} in a chain from {:#x}", c.blocks[first].rip)
            }
        }
    }
}

/// Translated code, chained or not as `opt` says.
fn run_jit(
    s: &State,
    guest: &mut Guest,
    opt: Options,
    budget: u64,
    irq: u64,
    counts: &mut Counts,
) -> (State, End) {
    if opt.chain {
        let run = Run { budget, cap: u64::MAX, irq, collide: false };
        jit_chained(s, guest, opt, run, counts)
    } else {
        jit(s, guest, opt, budget, counts)
    }
}

/// The guest rip of a point of the block the state is at.
fn s_rip(_cache: &HashMap<(u64, u16), Translated>, st: &State, p: Point) -> u64 {
    st.rip + u64::from(p.guest)
}

// ---- random numbers -------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*.
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    /// A value drawn towards the edges of the sizes.
    fn operand(&mut self) -> u64 {
        match self.below(8) {
            0 => 0,
            1 => u64::MAX,
            2 => [0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff]
                [self.below(9) as usize],
            3 => 0x8000_0000_0000_0000 | self.below(4),
            4 => 0x7fff_ffff_ffff_ffff - self.below(4),
            5 => self.below(0x200),
            _ => self.next(),
        }
    }
    /// XMM0-XMM15: halves from `operand`, a register sometimes a copy
    /// of another (so lanes compare equal).
    fn xmm(&mut self) -> [u128; 16] {
        let mut x = [0u128; 16];
        for k in 0..16 {
            x[k] = if k > 0 && self.below(4) == 0 {
                x[self.below(k as u64) as usize]
            } else {
                u128::from(self.operand()) | u128::from(self.operand()) << 64
            };
        }
        x
    }
    fn status(&mut self) -> u64 {
        let mut f = 0x202;
        for flag in [CF, PF, AF, ZF, SF, OF] {
            if self.below(2) == 1 {
                f |= flag;
            }
        }
        f
    }
}

// ---- the native cases -------------------------------------------------------

/// Which flags a case defines (the SDM leaves AF undefined after a
/// logical operation; the processor is compared on the others).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Arith,
    Logic,
    Exact,
    /// A shift by one: AF undefined.
    Shift1,
    /// A shift by more than one (or by CL): AF and OF undefined.
    Shift,
    /// A rotation by more than one (or by CL): OF undefined.
    Rotate,
    /// IMUL: SF, ZF, AF and PF undefined.
    Mul,
    /// BT and its kin: ZF kept, CF the bit, the others undefined.
    Bt,
    /// BSF, BSR: ZF alone defined.
    Scan,
    /// DIV, IDIV: every status flag undefined; #DE natively is not run.
    Div,
}

impl Kind {
    /// The status flags the SDM defines after it.
    fn defined(self) -> u64 {
        match self {
            Kind::Logic | Kind::Shift1 => STATUS & !AF,
            Kind::Shift => STATUS & !AF & !OF,
            Kind::Rotate => STATUS & !OF,
            Kind::Mul => CF | OF,
            Kind::Bt => CF | ZF,
            Kind::Scan => ZF,
            Kind::Div => 0,
            _ => STATUS,
        }
    }
}

/// The cases the interpreter takes over: RCL and RCR.
fn left_to_interpreter(text: &str) -> bool {
    text.starts_with("rcl") || text.starts_with("rcr")
}

struct Case {
    text: &'static str,
    kind: Kind,
    bytes: &'static [u8],
    #[cfg(target_arch = "x86_64")]
    native: fn(&mut [u64; 3], &mut u64),
}

macro_rules! case {
    ($text:literal, $kind:expr, [$($b:expr),*]) => {
        Case {
            text: $text,
            kind: $kind,
            bytes: &[$($b),*],
            #[cfg(target_arch = "x86_64")]
            native: {
                fn f(r: &mut [u64; 3], flags: &mut u64) {
                    // SAFETY: the instruction reads and writes only rax,
                    // rcx, rdx and RFLAGS (all operands of the block); the
                    // flags pushed and popped around it are the status
                    // flags and IF (no TF, no AC, DF clear) and the stack
                    // is the block's own (no `nostack`).
                    unsafe {
                        core::arch::asm!(
                            "push {f}", "popfq", $text, "pushfq", "pop {f}",
                            f = inout(reg) *flags,
                            inout("rax") r[0], inout("rcx") r[1], inout("rdx") r[2],
                        );
                    }
                }
                f
            },
        }
    };
}

#[rustfmt::skip]
static CASES: &[Case] = &[
    case!("add rax, rcx", Kind::Arith, [0x48, 0x01, 0xc8]),
    case!("add eax, ecx", Kind::Arith, [0x01, 0xc8]),
    case!("add cx, dx", Kind::Arith, [0x66, 0x01, 0xd1]),
    case!("add al, cl", Kind::Arith, [0x00, 0xc8]),
    case!("add ah, dl", Kind::Arith, [0x00, 0xd4]),
    case!("add dh, cl", Kind::Arith, [0x00, 0xce]),
    case!("sub rax, rcx", Kind::Arith, [0x48, 0x29, 0xc8]),
    case!("sub eax, ecx", Kind::Arith, [0x29, 0xc8]),
    case!("sub cx, dx", Kind::Arith, [0x66, 0x29, 0xd1]),
    case!("sub al, cl", Kind::Arith, [0x28, 0xc8]),
    case!("sub ah, dl", Kind::Arith, [0x28, 0xd4]),
    case!("sub dh, cl", Kind::Arith, [0x28, 0xce]),
    case!("adc rax, rcx", Kind::Arith, [0x48, 0x11, 0xc8]),
    case!("adc eax, ecx", Kind::Arith, [0x11, 0xc8]),
    case!("adc cx, dx", Kind::Arith, [0x66, 0x11, 0xd1]),
    case!("adc al, cl", Kind::Arith, [0x10, 0xc8]),
    case!("adc ah, dl", Kind::Arith, [0x10, 0xd4]),
    case!("adc dh, cl", Kind::Arith, [0x10, 0xce]),
    case!("sbb rax, rcx", Kind::Arith, [0x48, 0x19, 0xc8]),
    case!("sbb eax, ecx", Kind::Arith, [0x19, 0xc8]),
    case!("sbb cx, dx", Kind::Arith, [0x66, 0x19, 0xd1]),
    case!("sbb al, cl", Kind::Arith, [0x18, 0xc8]),
    case!("sbb ah, dl", Kind::Arith, [0x18, 0xd4]),
    case!("sbb dh, cl", Kind::Arith, [0x18, 0xce]),
    case!("sbb dx, 0x8000", Kind::Arith, [0x66, 0x81, 0xda, 0x00, 0x80]),
    case!("sbb al, 0x7f", Kind::Arith, [0x1c, 0x7f]),
    case!("sbb cl, -1", Kind::Arith, [0x80, 0xd9, 0xff]),
    case!("and rax, rcx", Kind::Logic, [0x48, 0x21, 0xc8]),
    case!("and eax, ecx", Kind::Logic, [0x21, 0xc8]),
    case!("and cx, dx", Kind::Logic, [0x66, 0x21, 0xd1]),
    case!("and al, cl", Kind::Logic, [0x20, 0xc8]),
    case!("and ah, dl", Kind::Logic, [0x20, 0xd4]),
    case!("and dh, cl", Kind::Logic, [0x20, 0xce]),
    case!("or rax, rcx", Kind::Logic, [0x48, 0x09, 0xc8]),
    case!("or eax, ecx", Kind::Logic, [0x09, 0xc8]),
    case!("or cx, dx", Kind::Logic, [0x66, 0x09, 0xd1]),
    case!("or al, cl", Kind::Logic, [0x08, 0xc8]),
    case!("or ah, dl", Kind::Logic, [0x08, 0xd4]),
    case!("or dh, cl", Kind::Logic, [0x08, 0xce]),
    case!("xor rax, rcx", Kind::Logic, [0x48, 0x31, 0xc8]),
    case!("xor eax, ecx", Kind::Logic, [0x31, 0xc8]),
    case!("xor cx, dx", Kind::Logic, [0x66, 0x31, 0xd1]),
    case!("xor al, cl", Kind::Logic, [0x30, 0xc8]),
    case!("xor ah, dl", Kind::Logic, [0x30, 0xd4]),
    case!("xor dh, cl", Kind::Logic, [0x30, 0xce]),
    case!("cmp rax, rcx", Kind::Arith, [0x48, 0x39, 0xc8]),
    case!("cmp eax, ecx", Kind::Arith, [0x39, 0xc8]),
    case!("cmp cx, dx", Kind::Arith, [0x66, 0x39, 0xd1]),
    case!("cmp al, cl", Kind::Arith, [0x38, 0xc8]),
    case!("cmp ah, dl", Kind::Arith, [0x38, 0xd4]),
    case!("cmp dh, cl", Kind::Arith, [0x38, 0xce]),
    case!("test rax, rcx", Kind::Logic, [0x48, 0x85, 0xc8]),
    case!("test eax, ecx", Kind::Logic, [0x85, 0xc8]),
    case!("test cx, dx", Kind::Logic, [0x66, 0x85, 0xd1]),
    case!("test al, cl", Kind::Logic, [0x84, 0xc8]),
    case!("test ah, dl", Kind::Logic, [0x84, 0xd4]),
    case!("test dh, cl", Kind::Logic, [0x84, 0xce]),
    case!("add rax, 0x7f", Kind::Arith, [0x48, 0x83, 0xc0, 0x7f]),
    case!("add ecx, -16", Kind::Arith, [0x83, 0xc1, 0xf0]),
    case!("add eax, 0x12345678", Kind::Arith, [0x05, 0x78, 0x56, 0x34, 0x12]),
    case!("add rdx, -1", Kind::Arith, [0x48, 0x83, 0xc2, 0xff]),
    case!("add al, 0x80", Kind::Arith, [0x04, 0x80]),
    case!("add cx, 0x1234", Kind::Arith, [0x66, 0x81, 0xc1, 0x34, 0x12]),
    case!("add dl, 3", Kind::Arith, [0x80, 0xc2, 0x03]),
    case!("sub rax, 0x7f", Kind::Arith, [0x48, 0x83, 0xe8, 0x7f]),
    case!("sub ecx, -16", Kind::Arith, [0x83, 0xe9, 0xf0]),
    case!("sub eax, 0x12345678", Kind::Arith, [0x2d, 0x78, 0x56, 0x34, 0x12]),
    case!("sub rdx, -1", Kind::Arith, [0x48, 0x83, 0xea, 0xff]),
    case!("sub al, 0x80", Kind::Arith, [0x2c, 0x80]),
    case!("sub cx, 0x1234", Kind::Arith, [0x66, 0x81, 0xe9, 0x34, 0x12]),
    case!("sub dl, 3", Kind::Arith, [0x80, 0xea, 0x03]),
    case!("adc rax, 0x7f", Kind::Arith, [0x48, 0x83, 0xd0, 0x7f]),
    case!("adc ecx, -16", Kind::Arith, [0x83, 0xd1, 0xf0]),
    case!("adc eax, 0x12345678", Kind::Arith, [0x15, 0x78, 0x56, 0x34, 0x12]),
    case!("adc rdx, -1", Kind::Arith, [0x48, 0x83, 0xd2, 0xff]),
    case!("adc al, 0x80", Kind::Arith, [0x14, 0x80]),
    case!("adc cx, 0x1234", Kind::Arith, [0x66, 0x81, 0xd1, 0x34, 0x12]),
    case!("adc dl, 3", Kind::Arith, [0x80, 0xd2, 0x03]),
    case!("sbb rax, 0x7f", Kind::Arith, [0x48, 0x83, 0xd8, 0x7f]),
    case!("sbb ecx, -16", Kind::Arith, [0x83, 0xd9, 0xf0]),
    case!("sbb eax, 0x12345678", Kind::Arith, [0x1d, 0x78, 0x56, 0x34, 0x12]),
    case!("sbb rdx, -1", Kind::Arith, [0x48, 0x83, 0xda, 0xff]),
    case!("sbb al, 0x80", Kind::Arith, [0x1c, 0x80]),
    case!("sbb cx, 0x1234", Kind::Arith, [0x66, 0x81, 0xd9, 0x34, 0x12]),
    case!("sbb dl, 3", Kind::Arith, [0x80, 0xda, 0x03]),
    case!("and rax, 0x7f", Kind::Logic, [0x48, 0x83, 0xe0, 0x7f]),
    case!("and ecx, -16", Kind::Logic, [0x83, 0xe1, 0xf0]),
    case!("and eax, 0x12345678", Kind::Logic, [0x25, 0x78, 0x56, 0x34, 0x12]),
    case!("and rdx, -1", Kind::Logic, [0x48, 0x83, 0xe2, 0xff]),
    case!("and al, 0x80", Kind::Logic, [0x24, 0x80]),
    case!("and cx, 0x1234", Kind::Logic, [0x66, 0x81, 0xe1, 0x34, 0x12]),
    case!("and dl, 3", Kind::Logic, [0x80, 0xe2, 0x03]),
    case!("or rax, 0x7f", Kind::Logic, [0x48, 0x83, 0xc8, 0x7f]),
    case!("or ecx, -16", Kind::Logic, [0x83, 0xc9, 0xf0]),
    case!("or eax, 0x12345678", Kind::Logic, [0x0d, 0x78, 0x56, 0x34, 0x12]),
    case!("or rdx, -1", Kind::Logic, [0x48, 0x83, 0xca, 0xff]),
    case!("or al, 0x80", Kind::Logic, [0x0c, 0x80]),
    case!("or cx, 0x1234", Kind::Logic, [0x66, 0x81, 0xc9, 0x34, 0x12]),
    case!("or dl, 3", Kind::Logic, [0x80, 0xca, 0x03]),
    case!("xor rax, 0x7f", Kind::Logic, [0x48, 0x83, 0xf0, 0x7f]),
    case!("xor ecx, -16", Kind::Logic, [0x83, 0xf1, 0xf0]),
    case!("xor eax, 0x12345678", Kind::Logic, [0x35, 0x78, 0x56, 0x34, 0x12]),
    case!("xor rdx, -1", Kind::Logic, [0x48, 0x83, 0xf2, 0xff]),
    case!("xor al, 0x80", Kind::Logic, [0x34, 0x80]),
    case!("xor cx, 0x1234", Kind::Logic, [0x66, 0x81, 0xf1, 0x34, 0x12]),
    case!("xor dl, 3", Kind::Logic, [0x80, 0xf2, 0x03]),
    case!("cmp rax, 0x7f", Kind::Arith, [0x48, 0x83, 0xf8, 0x7f]),
    case!("cmp ecx, -16", Kind::Arith, [0x83, 0xf9, 0xf0]),
    case!("cmp eax, 0x12345678", Kind::Arith, [0x3d, 0x78, 0x56, 0x34, 0x12]),
    case!("cmp rdx, -1", Kind::Arith, [0x48, 0x83, 0xfa, 0xff]),
    case!("cmp al, 0x80", Kind::Arith, [0x3c, 0x80]),
    case!("cmp cx, 0x1234", Kind::Arith, [0x66, 0x81, 0xf9, 0x34, 0x12]),
    case!("cmp dl, 3", Kind::Arith, [0x80, 0xfa, 0x03]),
    case!("test rcx, 0x100", Kind::Logic, [0x48, 0xf7, 0xc1, 0x00, 0x01, 0x00, 0x00]),
    case!("test eax, 0x80000000", Kind::Logic, [0xa9, 0x00, 0x00, 0x00, 0x80]),
    case!("test al, 1", Kind::Logic, [0xa8, 0x01]),
    case!("test dh, 0x40", Kind::Logic, [0xf6, 0xc6, 0x40]),
    case!("inc rax", Kind::Arith, [0x48, 0xff, 0xc0]),
    case!("inc ecx", Kind::Arith, [0xff, 0xc1]),
    case!("inc dx", Kind::Arith, [0x66, 0xff, 0xc2]),
    case!("inc al", Kind::Arith, [0xfe, 0xc0]),
    case!("inc ch", Kind::Arith, [0xfe, 0xc5]),
    case!("dec rax", Kind::Arith, [0x48, 0xff, 0xc8]),
    case!("dec ecx", Kind::Arith, [0xff, 0xc9]),
    case!("dec dx", Kind::Arith, [0x66, 0xff, 0xca]),
    case!("dec al", Kind::Arith, [0xfe, 0xc8]),
    case!("dec ch", Kind::Arith, [0xfe, 0xcd]),
    case!("neg rax", Kind::Arith, [0x48, 0xf7, 0xd8]),
    case!("neg ecx", Kind::Arith, [0xf7, 0xd9]),
    case!("neg dx", Kind::Arith, [0x66, 0xf7, 0xda]),
    case!("neg al", Kind::Arith, [0xf6, 0xd8]),
    case!("neg ch", Kind::Arith, [0xf6, 0xdd]),
    case!("not rax", Kind::Exact, [0x48, 0xf7, 0xd0]),
    case!("not ecx", Kind::Exact, [0xf7, 0xd1]),
    case!("not dx", Kind::Exact, [0x66, 0xf7, 0xd2]),
    case!("not al", Kind::Exact, [0xf6, 0xd0]),
    case!("not ch", Kind::Exact, [0xf6, 0xd5]),
    case!("mov rax, rcx", Kind::Exact, [0x48, 0x89, 0xc8]),
    case!("mov eax, ecx", Kind::Exact, [0x89, 0xc8]),
    case!("mov ax, cx", Kind::Exact, [0x66, 0x89, 0xc8]),
    case!("mov al, ch", Kind::Exact, [0x88, 0xe8]),
    case!("mov ah, dl", Kind::Exact, [0x88, 0xd4]),
    case!("movzx eax, cl", Kind::Exact, [0x0f, 0xb6, 0xc1]),
    case!("movzx rax, cx", Kind::Exact, [0x48, 0x0f, 0xb7, 0xc1]),
    case!("movzx ecx, dh", Kind::Exact, [0x0f, 0xb6, 0xce]),
    case!("movsx rcx, dl", Kind::Exact, [0x48, 0x0f, 0xbe, 0xca]),
    case!("movsx eax, cx", Kind::Exact, [0x0f, 0xbf, 0xc1]),
    case!("movsx ax, ch", Kind::Exact, [0x66, 0x0f, 0xbe, 0xc5]),
    case!("movsxd rdx, eax", Kind::Exact, [0x48, 0x63, 0xd0]),
    case!("mov eax, 0x87654321", Kind::Exact, [0xb8, 0x21, 0x43, 0x65, 0x87]),
    case!("mov rax, 0x123456789abcdef0", Kind::Exact, [0x48, 0xb8, 0xf0, 0xde, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12]),
    case!("mov rcx, -2", Kind::Exact, [0x48, 0xc7, 0xc1, 0xfe, 0xff, 0xff, 0xff]),
    case!("mov cl, 0x7f", Kind::Exact, [0xb1, 0x7f]),
    case!("mov dh, 0x80", Kind::Exact, [0xb6, 0x80]),
    case!("mov dx, 0xfedc", Kind::Exact, [0x66, 0xba, 0xdc, 0xfe]),
    case!("lea rax, [rcx+rdx*4+8]", Kind::Exact, [0x48, 0x8d, 0x44, 0x91, 0x08]),
    case!("lea eax, [rcx+rdx-0x1000]", Kind::Exact, [0x8d, 0x84, 0x11, 0x00, 0xf0, 0xff, 0xff]),
    case!("lea rdx, [rax*8]", Kind::Exact, [0x48, 0x8d, 0x14, 0xc5, 0x00, 0x00, 0x00, 0x00]),
    case!("lea cx, [rax+rdx*2+0x7fff]", Kind::Exact, [0x66, 0x8d, 0x8c, 0x50, 0xff, 0x7f, 0x00, 0x00]),
    case!("xchg rax, rcx", Kind::Exact, [0x48, 0x91]),
    case!("xchg ecx, edx", Kind::Exact, [0x87, 0xca]),
    case!("xchg al, dl", Kind::Exact, [0x86, 0xc2]),
    case!("xchg ah, cl", Kind::Exact, [0x86, 0xe1]),
    case!("xchg cx, ax", Kind::Exact, [0x66, 0x91]),
    case!("xchg edx, edx", Kind::Exact, [0x87, 0xd2]),
    case!("bswap rax", Kind::Exact, [0x48, 0x0f, 0xc8]),
    case!("bswap ecx", Kind::Exact, [0x0f, 0xc9]),
    case!("cdqe", Kind::Exact, [0x48, 0x98]),
    case!("cqo", Kind::Exact, [0x48, 0x99]),
    case!("cdq", Kind::Exact, [0x99]),
    case!("cwde", Kind::Exact, [0x98]),
    case!("nop", Kind::Exact, [0x90]),
    case!("cmovo rax, rcx", Kind::Exact, [0x48, 0x0f, 0x40, 0xc1]),
    case!("cmovo edx, eax", Kind::Exact, [0x0f, 0x40, 0xd0]),
    case!("seto al", Kind::Exact, [0x0f, 0x90, 0xc0]),
    case!("seto ch", Kind::Exact, [0x0f, 0x90, 0xc5]),
    case!("cmovno rax, rcx", Kind::Exact, [0x48, 0x0f, 0x41, 0xc1]),
    case!("cmovno edx, eax", Kind::Exact, [0x0f, 0x41, 0xd0]),
    case!("setno al", Kind::Exact, [0x0f, 0x91, 0xc0]),
    case!("setno ch", Kind::Exact, [0x0f, 0x91, 0xc5]),
    case!("cmovb rax, rcx", Kind::Exact, [0x48, 0x0f, 0x42, 0xc1]),
    case!("cmovb edx, eax", Kind::Exact, [0x0f, 0x42, 0xd0]),
    case!("setb al", Kind::Exact, [0x0f, 0x92, 0xc0]),
    case!("setb ch", Kind::Exact, [0x0f, 0x92, 0xc5]),
    case!("cmovae rax, rcx", Kind::Exact, [0x48, 0x0f, 0x43, 0xc1]),
    case!("cmovae edx, eax", Kind::Exact, [0x0f, 0x43, 0xd0]),
    case!("setae al", Kind::Exact, [0x0f, 0x93, 0xc0]),
    case!("setae ch", Kind::Exact, [0x0f, 0x93, 0xc5]),
    case!("cmove rax, rcx", Kind::Exact, [0x48, 0x0f, 0x44, 0xc1]),
    case!("cmove edx, eax", Kind::Exact, [0x0f, 0x44, 0xd0]),
    case!("sete al", Kind::Exact, [0x0f, 0x94, 0xc0]),
    case!("sete ch", Kind::Exact, [0x0f, 0x94, 0xc5]),
    case!("cmovne rax, rcx", Kind::Exact, [0x48, 0x0f, 0x45, 0xc1]),
    case!("cmovne edx, eax", Kind::Exact, [0x0f, 0x45, 0xd0]),
    case!("setne al", Kind::Exact, [0x0f, 0x95, 0xc0]),
    case!("setne ch", Kind::Exact, [0x0f, 0x95, 0xc5]),
    case!("cmovbe rax, rcx", Kind::Exact, [0x48, 0x0f, 0x46, 0xc1]),
    case!("cmovbe edx, eax", Kind::Exact, [0x0f, 0x46, 0xd0]),
    case!("setbe al", Kind::Exact, [0x0f, 0x96, 0xc0]),
    case!("setbe ch", Kind::Exact, [0x0f, 0x96, 0xc5]),
    case!("cmova rax, rcx", Kind::Exact, [0x48, 0x0f, 0x47, 0xc1]),
    case!("cmova edx, eax", Kind::Exact, [0x0f, 0x47, 0xd0]),
    case!("seta al", Kind::Exact, [0x0f, 0x97, 0xc0]),
    case!("seta ch", Kind::Exact, [0x0f, 0x97, 0xc5]),
    case!("cmovs rax, rcx", Kind::Exact, [0x48, 0x0f, 0x48, 0xc1]),
    case!("cmovs edx, eax", Kind::Exact, [0x0f, 0x48, 0xd0]),
    case!("sets al", Kind::Exact, [0x0f, 0x98, 0xc0]),
    case!("sets ch", Kind::Exact, [0x0f, 0x98, 0xc5]),
    case!("cmovns rax, rcx", Kind::Exact, [0x48, 0x0f, 0x49, 0xc1]),
    case!("cmovns edx, eax", Kind::Exact, [0x0f, 0x49, 0xd0]),
    case!("setns al", Kind::Exact, [0x0f, 0x99, 0xc0]),
    case!("setns ch", Kind::Exact, [0x0f, 0x99, 0xc5]),
    case!("cmovp rax, rcx", Kind::Exact, [0x48, 0x0f, 0x4a, 0xc1]),
    case!("cmovp edx, eax", Kind::Exact, [0x0f, 0x4a, 0xd0]),
    case!("setp al", Kind::Exact, [0x0f, 0x9a, 0xc0]),
    case!("setp ch", Kind::Exact, [0x0f, 0x9a, 0xc5]),
    case!("cmovnp rax, rcx", Kind::Exact, [0x48, 0x0f, 0x4b, 0xc1]),
    case!("cmovnp edx, eax", Kind::Exact, [0x0f, 0x4b, 0xd0]),
    case!("setnp al", Kind::Exact, [0x0f, 0x9b, 0xc0]),
    case!("setnp ch", Kind::Exact, [0x0f, 0x9b, 0xc5]),
    case!("cmovl rax, rcx", Kind::Exact, [0x48, 0x0f, 0x4c, 0xc1]),
    case!("cmovl edx, eax", Kind::Exact, [0x0f, 0x4c, 0xd0]),
    case!("setl al", Kind::Exact, [0x0f, 0x9c, 0xc0]),
    case!("setl ch", Kind::Exact, [0x0f, 0x9c, 0xc5]),
    case!("cmovge rax, rcx", Kind::Exact, [0x48, 0x0f, 0x4d, 0xc1]),
    case!("cmovge edx, eax", Kind::Exact, [0x0f, 0x4d, 0xd0]),
    case!("setge al", Kind::Exact, [0x0f, 0x9d, 0xc0]),
    case!("setge ch", Kind::Exact, [0x0f, 0x9d, 0xc5]),
    case!("cmovle rax, rcx", Kind::Exact, [0x48, 0x0f, 0x4e, 0xc1]),
    case!("cmovle edx, eax", Kind::Exact, [0x0f, 0x4e, 0xd0]),
    case!("setle al", Kind::Exact, [0x0f, 0x9e, 0xc0]),
    case!("setle ch", Kind::Exact, [0x0f, 0x9e, 0xc5]),
    case!("cmovg rax, rcx", Kind::Exact, [0x48, 0x0f, 0x4f, 0xc1]),
    case!("cmovg edx, eax", Kind::Exact, [0x0f, 0x4f, 0xd0]),
    case!("setg al", Kind::Exact, [0x0f, 0x9f, 0xc0]),
    case!("setg ch", Kind::Exact, [0x0f, 0x9f, 0xc5]),
    case!("shl rax, 1", Kind::Shift1, [0x48, 0xd1, 0xe0]),
    case!("shl eax, 1", Kind::Shift1, [0xd1, 0xe0]),
    case!("shl cx, 1", Kind::Shift1, [0x66, 0xd1, 0xe1]),
    case!("shl dl, 1", Kind::Shift1, [0xd0, 0xe2]),
    case!("shl ah, 1", Kind::Shift1, [0xd0, 0xe4]),
    case!("shr rax, 1", Kind::Shift1, [0x48, 0xd1, 0xe8]),
    case!("shr eax, 1", Kind::Shift1, [0xd1, 0xe8]),
    case!("shr cx, 1", Kind::Shift1, [0x66, 0xd1, 0xe9]),
    case!("shr dl, 1", Kind::Shift1, [0xd0, 0xea]),
    case!("sar rax, 1", Kind::Shift1, [0x48, 0xd1, 0xf8]),
    case!("sar eax, 1", Kind::Shift1, [0xd1, 0xf8]),
    case!("sar cx, 1", Kind::Shift1, [0x66, 0xd1, 0xf9]),
    case!("sar dh, 1", Kind::Shift1, [0xd0, 0xfe]),
    case!("rol rax, 1", Kind::Exact, [0x48, 0xd1, 0xc0]),
    case!("rol eax, 1", Kind::Exact, [0xd1, 0xc0]),
    case!("rol cx, 1", Kind::Exact, [0x66, 0xd1, 0xc1]),
    case!("rol dl, 1", Kind::Exact, [0xd0, 0xc2]),
    case!("ror rax, 1", Kind::Exact, [0x48, 0xd1, 0xc8]),
    case!("ror eax, 1", Kind::Exact, [0xd1, 0xc8]),
    case!("ror cx, 1", Kind::Exact, [0x66, 0xd1, 0xc9]),
    case!("ror ah, 1", Kind::Exact, [0xd0, 0xcc]),
    case!("shl rax, 5", Kind::Shift, [0x48, 0xc1, 0xe0, 0x05]),
    case!("shl eax, 31", Kind::Shift, [0xc1, 0xe0, 0x1f]),
    case!("shl rdx, 63", Kind::Shift, [0x48, 0xc1, 0xe2, 0x3f]),
    case!("shl cx, 7", Kind::Shift, [0x66, 0xc1, 0xe1, 0x07]),
    case!("shl dl, 3", Kind::Shift, [0xc0, 0xe2, 0x03]),
    case!("shr rax, 13", Kind::Shift, [0x48, 0xc1, 0xe8, 0x0d]),
    case!("shr eax, 31", Kind::Shift, [0xc1, 0xe8, 0x1f]),
    case!("shr ecx, 3", Kind::Shift, [0xc1, 0xe9, 0x03]),
    case!("shr cx, 15", Kind::Shift, [0x66, 0xc1, 0xe9, 0x0f]),
    case!("shr ah, 7", Kind::Shift, [0xc0, 0xec, 0x07]),
    case!("sar rax, 63", Kind::Shift, [0x48, 0xc1, 0xf8, 0x3f]),
    case!("sar edx, 7", Kind::Shift, [0xc1, 0xfa, 0x07]),
    case!("sar cx, 4", Kind::Shift, [0x66, 0xc1, 0xf9, 0x04]),
    case!("sar al, 6", Kind::Shift, [0xc0, 0xf8, 0x06]),
    case!("rol rax, 17", Kind::Rotate, [0x48, 0xc1, 0xc0, 0x11]),
    case!("rol eax, 8", Kind::Rotate, [0xc1, 0xc0, 0x08]),
    case!("rol cx, 9", Kind::Rotate, [0x66, 0xc1, 0xc1, 0x09]),
    case!("rol dl, 3", Kind::Rotate, [0xc0, 0xc2, 0x03]),
    case!("ror rax, 33", Kind::Rotate, [0x48, 0xc1, 0xc8, 0x21]),
    case!("ror edx, 13", Kind::Rotate, [0xc1, 0xca, 0x0d]),
    case!("ror cx, 4", Kind::Rotate, [0x66, 0xc1, 0xc9, 0x04]),
    case!("ror dh, 5", Kind::Rotate, [0xc0, 0xce, 0x05]),
    case!("shl rax, cl", Kind::Shift, [0x48, 0xd3, 0xe0]),
    case!("shl edx, cl", Kind::Shift, [0xd3, 0xe2]),
    case!("shr rax, cl", Kind::Shift, [0x48, 0xd3, 0xe8]),
    case!("shr edx, cl", Kind::Shift, [0xd3, 0xea]),
    case!("sar rdx, cl", Kind::Shift, [0x48, 0xd3, 0xfa]),
    case!("sar eax, cl", Kind::Shift, [0xd3, 0xf8]),
    case!("rol rax, cl", Kind::Rotate, [0x48, 0xd3, 0xc0]),
    case!("rol edx, cl", Kind::Rotate, [0xd3, 0xc2]),
    case!("ror rdx, cl", Kind::Rotate, [0x48, 0xd3, 0xca]),
    case!("ror eax, cl", Kind::Rotate, [0xd3, 0xc8]),
    case!("shl ecx, cl", Kind::Shift, [0xd3, 0xe1]),
    case!("shl dl, cl", Kind::Shift, [0xd2, 0xe2]),
    case!("shl ah, cl", Kind::Shift, [0xd2, 0xe4]),
    case!("shr dl, cl", Kind::Shift, [0xd2, 0xea]),
    case!("shr dh, cl", Kind::Shift, [0xd2, 0xee]),
    case!("sar al, cl", Kind::Shift, [0xd2, 0xf8]),
    case!("shl dx, cl", Kind::Shift, [0x66, 0xd3, 0xe2]),
    case!("shr ax, cl", Kind::Shift, [0x66, 0xd3, 0xe8]),
    case!("sar dx, cl", Kind::Shift, [0x66, 0xd3, 0xfa]),
    case!("rol dl, cl", Kind::Rotate, [0xd2, 0xc2]),
    case!("ror dh, cl", Kind::Rotate, [0xd2, 0xce]),
    case!("ror al, cl", Kind::Rotate, [0xd2, 0xc8]),
    case!("rol ah, cl", Kind::Rotate, [0xd2, 0xc4]),
    case!("rol cx, cl", Kind::Rotate, [0x66, 0xd3, 0xc1]),
    case!("ror ax, cl", Kind::Rotate, [0x66, 0xd3, 0xc8]),
    case!("ror dx, cl", Kind::Rotate, [0x66, 0xd3, 0xca]),
    case!("shld eax, ecx, 5", Kind::Shift, [0x0f, 0xa4, 0xc8, 0x05]),
    case!("shld rax, rdx, 13", Kind::Shift, [0x48, 0x0f, 0xa4, 0xd0, 0x0d]),
    case!("shrd edx, eax, 31", Kind::Shift, [0x0f, 0xac, 0xc2, 0x1f]),
    case!("shrd rdx, rcx, 1", Kind::Shift, [0x48, 0x0f, 0xac, 0xca, 0x01]),
    case!("shrd eax, edx, 0", Kind::Shift, [0x0f, 0xac, 0xd0, 0x00]),
    case!("shld rdx, rax, 63", Kind::Shift, [0x48, 0x0f, 0xa4, 0xc2, 0x3f]),
    case!("shld edx, eax, cl", Kind::Shift, [0x0f, 0xa5, 0xc2]),
    case!("shld eax, ecx, cl", Kind::Shift, [0x0f, 0xa5, 0xc8]),
    case!("shrd rax, rdx, cl", Kind::Shift, [0x48, 0x0f, 0xad, 0xd0]),
    case!("shrd edx, ecx, cl", Kind::Shift, [0x0f, 0xad, 0xca]),
    case!("rcl eax, 1", Kind::Exact, [0xd1, 0xd0]),
    case!("rcr rdx, 1", Kind::Exact, [0x48, 0xd1, 0xda]),
    case!("imul rax, rcx", Kind::Mul, [0x48, 0x0f, 0xaf, 0xc1]),
    case!("imul eax, ecx", Kind::Mul, [0x0f, 0xaf, 0xc1]),
    case!("imul cx, dx", Kind::Mul, [0x66, 0x0f, 0xaf, 0xca]),
    case!("imul rdx, rax, 0x7fffffff", Kind::Mul, [0x48, 0x69, 0xd0, 0xff, 0xff, 0xff, 0x7f]),
    case!("imul eax, edx, -3", Kind::Mul, [0x6b, 0xc2, 0xfd]),
    case!("imul cx, ax, 0x1234", Kind::Mul, [0x66, 0x69, 0xc8, 0x34, 0x12]),
    case!("imul rcx, rcx, -128", Kind::Mul, [0x48, 0x6b, 0xc9, 0x80]),
    case!("mul rcx", Kind::Mul, [0x48, 0xf7, 0xe1]),
    case!("mul ecx", Kind::Mul, [0xf7, 0xe1]),
    case!("mul rdx", Kind::Mul, [0x48, 0xf7, 0xe2]),
    case!("mul eax", Kind::Mul, [0xf7, 0xe0]),
    case!("imul rcx", Kind::Mul, [0x48, 0xf7, 0xe9]),
    case!("imul ecx", Kind::Mul, [0xf7, 0xe9]),
    case!("imul rdx", Kind::Mul, [0x48, 0xf7, 0xea]),
    case!("imul eax", Kind::Mul, [0xf7, 0xe8]),
    case!("bt rax, rcx", Kind::Bt, [0x48, 0x0f, 0xa3, 0xc8]),
    case!("bt edx, eax", Kind::Bt, [0x0f, 0xa3, 0xc2]),
    case!("bts rax, rcx", Kind::Bt, [0x48, 0x0f, 0xab, 0xc8]),
    case!("btr edx, ecx", Kind::Bt, [0x0f, 0xb3, 0xca]),
    case!("btc cx, ax", Kind::Bt, [0x66, 0x0f, 0xbb, 0xc1]),
    case!("bt rax, 63", Kind::Bt, [0x48, 0x0f, 0xba, 0xe0, 0x3f]),
    case!("bts ecx, 40", Kind::Bt, [0x0f, 0xba, 0xe9, 0x28]),
    case!("btr rdx, 7", Kind::Bt, [0x48, 0x0f, 0xba, 0xf2, 0x07]),
    case!("btc eax, 31", Kind::Bt, [0x0f, 0xba, 0xf8, 0x1f]),
    case!("bsf rax, rcx", Kind::Scan, [0x48, 0x0f, 0xbc, 0xc1]),
    case!("bsr rax, rcx", Kind::Scan, [0x48, 0x0f, 0xbd, 0xc1]),
    case!("bsf eax, edx", Kind::Scan, [0x0f, 0xbc, 0xc2]),
    case!("bsr edx, ecx", Kind::Scan, [0x0f, 0xbd, 0xd1]),
    case!("bsf cx, dx", Kind::Scan, [0x66, 0x0f, 0xbc, 0xca]),
    case!("bsr ax, cx", Kind::Scan, [0x66, 0x0f, 0xbd, 0xc1]),
    case!("endbr64", Kind::Exact, [0xf3, 0x0f, 0x1e, 0xfa]),
    case!("div rcx", Kind::Div, [0x48, 0xf7, 0xf1]),
    case!("div ecx", Kind::Div, [0xf7, 0xf1]),
    case!("div cx", Kind::Div, [0x66, 0xf7, 0xf1]),
    case!("div cl", Kind::Div, [0xf6, 0xf1]),
    case!("div ah", Kind::Div, [0xf6, 0xf4]),
    case!("idiv rcx", Kind::Div, [0x48, 0xf7, 0xf9]),
    case!("idiv ecx", Kind::Div, [0xf7, 0xf9]),
    case!("idiv cx", Kind::Div, [0x66, 0xf7, 0xf9]),
    case!("idiv cl", Kind::Div, [0xf6, 0xf9]),
    case!("idiv ch", Kind::Div, [0xf6, 0xfd]),
    case!("div rax", Kind::Div, [0x48, 0xf7, 0xf0]),
    case!("idiv rdx", Kind::Div, [0x48, 0xf7, 0xfa]),
];

const CODE: u64 = 0x1000_0000;
const DATA: u64 = 0x2000_0000;
const RO: u64 = 0x2000_4000;
const STACK: u64 = 0x3000_0000;

fn layout() -> Guest {
    let mut g = Guest::default();
    g.map(CODE, 2, false, true);
    g.map(DATA, 4, true, false);
    g.map(RO, 1, false, false);
    g.map(STACK, 2, true, false);
    g
}

#[test]
fn native() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut checked = 0;
    let (mut div_runs, mut div_fell_back) = (0u64, 0u64);
    for case in CASES {
        let mut guest = layout();
        let mut code = case.bytes.to_vec();
        code.push(0xcc);
        guest.poke(CODE, &code);
        for _ in 0..300 {
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = rng.operand();
            }
            gpr[4] = STACK + 0x1000;
            if case.kind == Kind::Div {
                // A dividend whose high half is the low half's extension
                // (zero or sign) most of the time, as compilers make it:
                // the translated path; else the 128-bit one, the
                // interpreter's.
                gpr[2] = match rng.below(4) {
                    0 => gpr[2],
                    1 => 0,
                    _ => ((gpr[0] as i64) >> 63) as u64,
                };
                if rng.below(4) == 0 {
                    gpr[1] &= 0xff;
                }
            }
            let rflags = rng.status();
            let s = State { gpr, rip: CODE, rflags, xmm: rng.xmm(), mxcsr: MXCSR, cs: CS64 };
            let (want, we) = interpret(&s, &mut guest.clone(), 100);
            let mut counts = Counts::default();
            let opt = Options {
                flagm: rng.below(2) == 0,
                max_insns: 64,
                chain: rng.below(2) == 0,
                lse: rng.below(2) == 0,
                order: order(&mut rng),
                fp: true,
                liveness: true,
                ret_stack: rng.below(2) == 0,
                m32: false,
            };
            let (got, ge) = run_jit(&s, &mut guest.clone(), opt, 100, 0, &mut counts);
            if case.kind == Kind::Div {
                // Translated, or fallen back to the interpreter (#DE, a
                // 128-bit dividend).
                assert_eq!(counts.interpreted, counts.fallbacks, "{}: fallbacks", case.text);
                div_fell_back += counts.fallbacks;
                div_runs += 1;
            } else {
                assert_eq!(
                    counts.interpreted > 0,
                    left_to_interpreter(case.text),
                    "{}: translated or not",
                    case.text
                );
            }
            assert_eq!(ge, we, "{}: from {s:x?}", case.text);
            assert_eq!(got, want, "{}: translated vs interpreted, from {s:x?}", case.text);
            #[cfg(target_arch = "x86_64")]
            if !matches!(we, End::Exit(Exit::Exception { vector: 0, .. })) {
                let mut r = [gpr[0], gpr[1], gpr[2]];
                let mut f = rflags;
                (case.native)(&mut r, &mut f);
                let defined = case.kind.defined();
                assert_eq!(
                    [got.gpr[0], got.gpr[1], got.gpr[2]],
                    r,
                    "{}: translated vs native, from {s:x?}",
                    case.text
                );
                assert_eq!(
                    got.rflags & defined,
                    f & defined,
                    "{}: flags vs native, from {s:x?}",
                    case.text
                );
            }
            checked += 1;
        }
    }
    assert_eq!(checked, CASES.len() * 300);
    // DIV and IDIV: mostly translated, the rest exact through the
    // interpreter.
    assert!(div_fell_back > 0 && div_fell_back * 4 < div_runs * 3, "{div_fell_back} of {div_runs}");
}

/// Opcodes the random programs draw from: the translated forms, and
/// some the interpreter takes over (shifts, multiplication, division,
/// bit tests, string moves, locked operations).
const PRIMARY: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x10, 0x11, 0x12, 0x13,
    0x14, 0x15, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x28, 0x29,
    0x2a, 0x2b, 0x2c, 0x2d, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d,
    0x50, 0x53, 0x55, 0x58, 0x5b, 0x5d, 0x63, 0x68, 0x6a, 0x70, 0x74, 0x75, 0x76, 0x77, 0x7a, 0x7c,
    0x7f, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8d, 0x90, 0x91, 0x92,
    0x98, 0x99, 0xa8, 0xa9, 0xb0, 0xb4, 0xb8, 0xbb, 0xc6, 0xc7, 0xc9, 0xf6, 0xf7, 0xfe, 0xff, 0xfc,
    0xfd, 0xc1, 0xd1, 0xd3, 0x69, 0x6b, 0xa4, 0xa5, 0xaa, 0xab, 0xeb, 0xe8, 0xc3, 0x9c, 0x9d, 0xf5,
    0xf8, 0xf9, 0xc0, 0xd0, 0xd2, 0xc1, 0xd3, 0x8f,
];
const SECOND: &[u8] = &[
    0x1f, 0x40, 0x42, 0x44, 0x45, 0x46, 0x47, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x84, 0x85, 0x86,
    0x87, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xb6, 0xb7,
    0xbe, 0xbf, 0xc8, 0xcb, 0xaf, 0xa3, 0xab, 0xb1, 0xc1, 0xbc, 0xb3, 0xbb, 0xba, 0xbd, 0x18, 0x1e,
    0x0d, 0xa3, 0xba, 0xb0, 0xc0, 0xc7, 0xae, 0x10, 0x11, 0x28, 0x29, 0x54, 0x55, 0x56, 0x57, 0x6e,
    0x6f, 0x7e, 0x7f, 0xd4, 0xd6, 0xdb, 0xdf, 0xeb, 0xef, 0xf8, 0xfb, 0xfc, 0xfe, 0x74, 0x76, 0x58,
    0x70, 0x2a, 0x2c, 0x2d, 0x2e, 0x2f, 0x51, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0xc2, 0xe6,
    0x60, 0x63, 0x64, 0x67, 0x69, 0x6c, 0x71, 0x72, 0x73, 0xd7, 0xa4, 0xa5, 0xac, 0xad,
];

/// One of the two ways of making guest loads (`Order`).
fn order(rng: &mut Rng) -> Order {
    if rng.below(2) == 0 { Order::Rcpc } else { Order::Rcsc }
}

/// One random instruction (its bytes), or None if it does not decode.
fn random_insn(rng: &mut Rng) -> Option<Vec<u8>> {
    let mut b = Vec::new();
    if rng.below(10) == 0 {
        b.push(0x66);
    }
    if rng.below(12) == 0 {
        b.push(0xf0);
    }
    if rng.below(25) == 0 {
        b.push(0x65);
    }
    if rng.below(30) == 0 {
        b.push(0xf3);
    }
    if rng.below(30) == 0 {
        b.push(0xf2);
    }
    if rng.below(2) == 0 {
        b.push(0x40 | rng.below(16) as u8);
    }
    if rng.below(5) == 0 {
        b.push(0x0f);
        b.push(SECOND[rng.below(SECOND.len() as u64) as usize]);
    } else {
        b.push(PRIMARY[rng.below(PRIMARY.len() as u64) as usize]);
    }
    // ModRM: memory forms through a base register (or RIP), small
    // displacements, so most accesses land in the mapped pages.
    let mut modrm = rng.below(256) as u8;
    if modrm >> 6 == 2 && rng.below(2) == 0 {
        modrm &= 0x7f;
    }
    b.push(modrm);
    for _ in 0..10 {
        b.push(match rng.below(4) {
            0 => 0,
            1 => 0xff,
            _ => rng.below(256) as u8,
        });
    }
    let insn = x64emu::decode::decode(&b).ok()?;
    b.truncate(usize::from(insn.len));
    // A relative branch: mostly forward and short (else it leaves the
    // code, and the program ends in a fetch fault).
    let rel = match (insn.map, insn.op) {
        (x64emu::decode::Map::Primary, 0x70..=0x7f | 0xeb) => 1,
        (x64emu::decode::Map::Primary, 0xe8 | 0xe9) | (x64emu::decode::Map::M0F, 0x80..=0x8f) => 4,
        _ => 0,
    };
    if rel != 0 && rng.below(8) != 0 {
        let at = b.len() - rel;
        b[at] = rng.below(24) as u8;
        for x in &mut b[at + 1..] {
            *x = 0;
        }
    }
    Some(b)
}

#[test]
fn random_programs() {
    // X64JIT_FUZZ_ROUNDS and X64JIT_FUZZ_SEED for a longer or another
    // run (WORKFLOW "The x64 JIT").
    let env = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok());
    let rounds = env("X64JIT_FUZZ_ROUNDS").unwrap_or(6000);
    let mut rng = Rng(env("X64JIT_FUZZ_SEED").unwrap_or(0x0123_4567_89ab_cdef) | 1);
    let mut counts = Counts::default();
    let (mut compared, mut skipped) = (0, 0);
    let mut faults_seen = 0;
    for round in 0..rounds {
        let mut guest = layout();
        let mut code = Vec::new();
        let n = 1 + rng.below(40);
        for _ in 0..n {
            if let Some(i) = random_insn(&mut rng) {
                code.extend_from_slice(&i);
            }
        }
        code.push(0xcc);
        guest.poke(CODE, &code);
        // Data the programs read, pointers into it.
        let mut data = vec![0u8; 0x4000];
        for d in data.iter_mut() {
            *d = rng.below(256) as u8;
        }
        guest.poke(DATA, &data);
        let mut ro = vec![0u8; 0x1000];
        for d in ro.iter_mut() {
            *d = rng.below(256) as u8;
        }
        guest.poke(RO, &ro);
        let mut gpr = [0u64; 16];
        for (k, g) in gpr.iter_mut().enumerate() {
            *g = match rng.below(4) {
                0 | 1 if k != 4 => DATA + 0x100 + rng.below(0x3e00),
                2 if k != 4 => RO + rng.below(0x1000),
                _ => rng.operand(),
            };
        }
        gpr[4] = STACK + 0x1000 + rng.below(0x800) / 8 * 8;
        let mut rflags = rng.status();
        if rng.below(8) == 0 {
            rflags |= DF;
        }
        let mut xmm = rng.xmm();
        for x in xmm.iter_mut() {
            if rng.below(2) == 0 {
                let double = rng.below(2) == 0;
                *x = special_xmm(&mut rng, double);
            }
        }
        let mxcsr = if rng.below(4) == 0 { mxcsr(&mut rng) } else { MXCSR };
        let s = State { gpr, rip: CODE, rflags, xmm, mxcsr, cs: CS64 };
        let mut g1 = guest.clone();
        let (want, we) = interpret(&s, &mut g1, 2000);
        let mut g2 = guest.clone();
        let opt = Options {
            flagm: rng.below(2) == 0,
            max_insns: 1 + rng.below(64) as u32,
            chain: rng.below(2) == 0,
            lse: rng.below(4) != 0,
            order: order(&mut rng),
            fp: rng.below(8) != 0,
            liveness: rng.below(4) != 0,
            ret_stack: rng.below(4) != 0,
            m32: false,
        };
        let irq = if rng.below(4) == 0 { 1 + rng.below(200) } else { 0 };
        let (got, ge) = run_jit(&s, &mut g2, opt, 2000, irq, &mut counts);
        if we == End::Budget || ge == End::Budget {
            skipped += 1;
            continue;
        }
        if let End::Exit(Exit::Exception { vector: 14, .. }) = we {
            faults_seen += 1;
        }
        let program: Vec<String> = code.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(ge, we, "round {round}: how it stopped; program {}", program.join(" "));
        assert_eq!(got, want, "round {round}: state; program {}", program.join(" "));
        if let Some(page) = g2.same(&g1) {
            panic!(
                "round {round}: memory differs at page {page:#x}; program {}",
                program.join(" ")
            );
        }
        compared += 1;
    }
    eprintln!(
        "random_programs: {compared} compared, {skipped} over budget, {faults_seen} ended in a page fault; \
         {:.1} host words per guest instruction; {counts:?}",
        counts.words as f64 / counts.translated.max(1) as f64
    );
    assert!(compared > rounds * 2 / 3);
    assert!(counts.translated > 20 * counts.interpreted / 10, "{counts:?}");
}

/// Loop bodies for `chained_loops`: instructions on eax, edx, ebx, esi
/// and memory at rdi (translated forms, a few the interpreter takes, a
/// short forward Jcc), never touching ecx (the loop's count), r9 (a
/// function's address), rdi or rsp.
fn loop_insn(rng: &mut Rng, out: &mut Vec<u8>) {
    let disp = (rng.below(32) * 4) as u8;
    let imm = rng.below(256) as u8;
    let insn: &[u8] = match rng.below(18) {
        0 => &[0x01, 0xd8],
        1 => &[0x29, 0xd0],
        2 => &[0x31, 0xc2],
        3 => &[0x21, 0xd3],
        4 => &[0x09, 0xc6],
        5 => &[0x8d, 0x74, 0x50, 0x05],
        6 => &[0x89, 0x47, disp],
        7 => &[0x03, 0x47, disp],
        8 => &[0x83, 0xc0, imm],
        9 => &[0x83, 0xfa, imm],
        10 => &[0x0f, 0x4c, 0xc3],
        11 => &[0x0f, 0x94, 0xc3],
        12 => &[0x11, 0xd0],
        13 => &[0x19, 0xde],
        14 => &[0x48, 0xc1, 0xe0, 0x03],
        15 => &[0xf7, 0xd0],
        16 => &[0x48, 0x0f, 0xaf, 0xc2],
        _ => &[0x70 | (imm & 0xf), 0x02, 0x01, 0xd8],
    };
    out.extend_from_slice(insn);
}

/// Loops of calls, chained (ROADMAP XT step 2's step 8): `mov ecx, K;
/// lea r9, [F]; L: body; call r9; body; call F; dec ecx; jnz L; int3;
/// F: body; ret`, so direct exits are linked and run again, returns and
/// `call r9` go through the table, a small budget per chain ends chains
/// by BUDGET and IRQs mark them: translated = interpreted.
#[test]
fn chained_loops() {
    let mut rng = Rng(0x5eed_c4a1_2d3b_0001);
    let mut counts = Counts::default();
    let mut compared = 0;
    for round in 0..1500 {
        let mut code = Vec::new();
        let k = 1 + rng.below(30) as u32;
        code.push(0xb9);
        code.extend_from_slice(&k.to_le_bytes());
        // lea r9, [rip + F]: patched below.
        code.extend_from_slice(&[0x4c, 0x8d, 0x0d, 0, 0, 0, 0]);
        let lea_end = code.len();
        let top = code.len();
        for _ in 0..rng.below(12) {
            loop_insn(&mut rng, &mut code);
        }
        code.extend_from_slice(&[0x41, 0xff, 0xd1]);
        for _ in 0..rng.below(12) {
            loop_insn(&mut rng, &mut code);
        }
        code.push(0xe8);
        let call_at = code.len();
        code.extend_from_slice(&[0; 4]);
        code.extend_from_slice(&[0xff, 0xc9, 0x0f, 0x85]);
        let back = top as i32 - (code.len() as i32 + 4);
        code.extend_from_slice(&back.to_le_bytes());
        code.push(0xcc);
        let f = code.len();
        for _ in 0..rng.below(10) {
            loop_insn(&mut rng, &mut code);
        }
        code.push(0xc3);
        code[lea_end - 4..lea_end].copy_from_slice(&((f - lea_end) as i32).to_le_bytes());
        code[call_at..call_at + 4].copy_from_slice(&((f - (call_at + 4)) as i32).to_le_bytes());

        let mut guest = layout();
        guest.poke(CODE, &code);
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.operand();
        }
        gpr[7] = DATA + 0x100;
        gpr[4] = STACK + 0x1000;
        let s =
            State { gpr, rip: CODE, rflags: rng.status(), xmm: rng.xmm(), mxcsr: MXCSR, cs: CS64 };
        let mut g1 = guest.clone();
        let (want, we) = interpret(&s, &mut g1, 100_000);
        let mut g2 = guest.clone();
        let opt = Options {
            flagm: rng.below(2) == 0,
            max_insns: 1 + rng.below(16) as u32,
            chain: true,
            lse: true,
            order: order(&mut rng),
            fp: true,
            liveness: true,
            ret_stack: rng.below(4) != 0,
            m32: false,
        };
        let cap = 64 + rng.below(400);
        let irq = if rng.below(2) == 0 { 1 + rng.below(300) } else { 0 };
        let run = Run { budget: 100_000, cap, irq, collide: rng.below(2) == 0 };
        let (got, ge) = jit_chained(&s, &mut g2, opt, run, &mut counts);
        let program: Vec<String> = code.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            we,
            End::Exit(Exit::Exception { vector: 3, error: 0, cr2: None }),
            "round {round}"
        );
        assert_eq!(ge, we, "round {round}: how it stopped; program {}", program.join(" "));
        assert_eq!(got, want, "round {round}: state; program {}", program.join(" "));
        assert!(g2.same(&g1).is_none(), "round {round}: memory; program {}", program.join(" "));
        compared += 1;
    }
    eprintln!("chained_loops: {compared} compared; {counts:?}");
    assert!(counts.links > 1000 && counts.fills > 1000, "{counts:?}");
    assert!(counts.budgets > 100 && counts.irqs > 100, "{counts:?}");
}

/// LOCKed instructions, XCHG with memory and the fences (ROADMAP XT
/// step 2's step 11): translated (FEAT_LSE's atomics) against
/// interpreted, registers, flags and memory, at aligned addresses (where
/// each must be translated), unaligned ones (an alignment fault: the
/// interpreter's), a read-only page and an unmapped one (the fault).
/// The forms LOCK does not translate run in the interpreter.
#[test]
fn locked_forms() {
    #[rustfmt::skip]
    let forms: &[(&str, &[u8])] = &[
        ("lock add [rdi], rcx", &[0xf0, 0x48, 0x01, 0x0f]),
        ("lock add [rdi], ecx", &[0xf0, 0x01, 0x0f]),
        ("lock add [rdi], cx", &[0x66, 0xf0, 0x01, 0x0f]),
        ("lock add [rdi], cl", &[0xf0, 0x00, 0x0f]),
        ("lock add [rdi], ah", &[0xf0, 0x00, 0x27]),
        ("lock sub [rdi], rcx", &[0xf0, 0x48, 0x29, 0x0f]),
        ("lock sub [rdi], dl", &[0xf0, 0x28, 0x17]),
        ("lock and [rdi], ecx", &[0xf0, 0x21, 0x0f]),
        ("lock and [rdi], dx", &[0x66, 0xf0, 0x21, 0x17]),
        ("lock or [rdi], rdx", &[0xf0, 0x48, 0x09, 0x17]),
        ("lock or byte [rdi], 0x81", &[0xf0, 0x80, 0x0f, 0x81]),
        ("lock xor [rdi], ecx", &[0xf0, 0x31, 0x0f]),
        ("lock add qword [rdi+8], -3", &[0xf0, 0x48, 0x83, 0x47, 0x08, 0xfd]),
        ("lock sub dword [rdi], 0x12345678", &[0xf0, 0x81, 0x2f, 0x78, 0x56, 0x34, 0x12]),
        ("lock and qword [rdi], -0x10000", &[0xf0, 0x48, 0x81, 0x27, 0x00, 0x00, 0xff, 0xff]),
        ("lock xor word [rdi], 0x5a5a", &[0x66, 0xf0, 0x81, 0x37, 0x5a, 0x5a]),
        ("lock inc qword [rdi]", &[0xf0, 0x48, 0xff, 0x07]),
        ("lock dec dword [rdi]", &[0xf0, 0xff, 0x0f]),
        ("lock inc byte [rdi]", &[0xf0, 0xfe, 0x07]),
        ("lock dec word [rdi]", &[0x66, 0xf0, 0xff, 0x0f]),
        ("lock not qword [rdi]", &[0xf0, 0x48, 0xf7, 0x17]),
        ("lock not byte [rdi]", &[0xf0, 0xf6, 0x17]),
        ("xchg [rdi], rcx", &[0x48, 0x87, 0x0f]),
        ("xchg [rdi], ecx", &[0x87, 0x0f]),
        ("xchg [rdi], dh", &[0x86, 0x37]),
        ("lock xchg [rdi], dx", &[0x66, 0xf0, 0x87, 0x17]),
        ("lock cmpxchg [rdi], rcx", &[0xf0, 0x48, 0x0f, 0xb1, 0x0f]),
        ("lock cmpxchg [rdi], ecx", &[0xf0, 0x0f, 0xb1, 0x0f]),
        ("lock cmpxchg [rdi], dx", &[0x66, 0xf0, 0x0f, 0xb1, 0x17]),
        ("lock cmpxchg [rdi], cl", &[0xf0, 0x0f, 0xb0, 0x0f]),
        ("lock cmpxchg [rdi], ah", &[0xf0, 0x0f, 0xb0, 0x27]),
        ("lock xadd [rdi], rcx", &[0xf0, 0x48, 0x0f, 0xc1, 0x0f]),
        ("lock xadd [rdi], edx", &[0xf0, 0x0f, 0xc1, 0x17]),
        ("lock xadd [rdi], ch", &[0xf0, 0x0f, 0xc0, 0x2f]),
        ("lock cmpxchg16b [rdi]", &[0xf0, 0x48, 0x0f, 0xc7, 0x0f]),
        ("mfence", &[0x0f, 0xae, 0xf0]),
        ("lfence", &[0x0f, 0xae, 0xe8]),
        ("sfence", &[0x0f, 0xae, 0xf8]),
        // The interpreter's: carry in, NEG, the bit tests, CMPXCHG8B.
        ("interpreted: lock adc [rdi], ecx", &[0xf0, 0x11, 0x0f]),
        ("interpreted: lock neg dword [rdi]", &[0xf0, 0xf7, 0x1f]),
        ("interpreted: lock bts dword [rdi], 3", &[0xf0, 0x0f, 0xba, 0x2f, 0x03]),
        ("interpreted: lock cmpxchg8b [rdi]", &[0xf0, 0x0f, 0xc7, 0x0f]),
    ];
    let mut rng = Rng(0x10c4_ed00_a70e_1c5d);
    let mut translated = 0;
    for &(text, bytes) in forms {
        for round in 0..400 {
            let mut guest = layout();
            let mut code = bytes.to_vec();
            code.push(0xcc);
            guest.poke(CODE, &code);
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = rng.operand();
            }
            gpr[4] = STACK + 0x1000;
            // Where: mostly aligned in the data pages, else unaligned,
            // read-only or unmapped.
            let at = match rng.below(16) {
                0 => DATA + 1 + rng.below(0x3fe0),
                1 => RO + rng.below(0x100) * 16,
                2 => 0x4000_0000,
                _ => DATA + rng.below(0x3fe) * 16,
            };
            gpr[7] = at;
            let mut data = [0u8; 24];
            for b in data.iter_mut() {
                *b = rng.operand() as u8;
            }
            // CMPXCHG: equal half the time.
            if rng.below(2) == 0 {
                data[..8].copy_from_slice(&gpr[0].to_le_bytes());
                data[8..16].copy_from_slice(&gpr[2].to_le_bytes());
            }
            if (DATA..DATA + 0x4000).contains(&at) {
                guest.poke(at, &data);
            }
            let s = State {
                gpr,
                rip: CODE,
                rflags: rng.status(),
                xmm: rng.xmm(),
                mxcsr: MXCSR,
                cs: CS64,
            };
            let mut g1 = guest.clone();
            let (want, we) = interpret(&s, &mut g1, 10);
            let mut g2 = guest.clone();
            let mut counts = Counts::default();
            let lse = rng.below(8) != 0;
            let opt = Options {
                flagm: rng.below(2) == 0,
                lse,
                order: order(&mut rng),
                ..Options::default()
            };
            let (got, ge) = run_jit(&s, &mut g2, opt, 10, 0, &mut counts);
            assert_eq!(ge, we, "{text} (round {round}): how it stopped, from {s:x?}");
            assert_eq!(got, want, "{text} (round {round}): translated vs interpreted, from {s:x?}");
            if let Some(page) = g2.same(&g1) {
                panic!("{text} (round {round}): memory differs at page {page:#x}, from {s:x?}");
            }
            let fence = text.ends_with("fence");
            let aligned = (DATA..DATA + 0x4000).contains(&at) && at % 16 == 0;
            if (lse || fence) && aligned && !text.starts_with("interpreted") {
                assert_eq!(counts.interpreted, 0, "{text}: translated");
                translated += 1;
            }
            if text.starts_with("interpreted") || !lse && !fence {
                assert!(counts.interpreted > 0, "{text}: left to the interpreter");
            }
        }
    }
    assert!(translated > forms.len() * 200, "{translated}");
}

/// SSE moves and integer lanes (ROADMAP XT step 2's step 12):
/// translated against interpreted, registers, XMM registers, flags and
/// memory, at aligned addresses (where each must be translated),
/// unaligned ones (MOVAPS and the lane operations' #GP), a store
/// crossing into a read-only page (nothing written), a read-only page
/// and an unmapped one.
#[test]
fn sse_forms() {
    #[rustfmt::skip]
    let forms: &[(&str, &[u8])] = &[
        ("movaps xmm1, xmm2", &[0x0f, 0x28, 0xca]),
        ("movaps xmm1, [rdi]", &[0x0f, 0x28, 0x0f]),
        ("movaps [rdi], xmm1", &[0x0f, 0x29, 0x0f]),
        ("movups xmm1, [rdi]", &[0x0f, 0x10, 0x0f]),
        ("movups [rdi], xmm1", &[0x0f, 0x11, 0x0f]),
        ("movupd xmm9, xmm2", &[0x66, 0x44, 0x0f, 0x10, 0xca]),
        ("movss xmm1, [rdi]", &[0xf3, 0x0f, 0x10, 0x0f]),
        ("movss xmm1, xmm2", &[0xf3, 0x0f, 0x10, 0xca]),
        ("movss [rdi], xmm1", &[0xf3, 0x0f, 0x11, 0x0f]),
        ("movss xmm2, xmm1 (11)", &[0xf3, 0x0f, 0x11, 0xca]),
        ("movsd xmm1, [rdi]", &[0xf2, 0x0f, 0x10, 0x0f]),
        ("movsd xmm1, xmm2", &[0xf2, 0x0f, 0x10, 0xca]),
        ("movsd [rdi], xmm1", &[0xf2, 0x0f, 0x11, 0x0f]),
        ("movdqa xmm1, [rdi]", &[0x66, 0x0f, 0x6f, 0x0f]),
        ("movdqa [rdi], xmm1", &[0x66, 0x0f, 0x7f, 0x0f]),
        ("movdqu xmm1, [rdi]", &[0xf3, 0x0f, 0x6f, 0x0f]),
        ("movdqu [rdi], xmm1", &[0xf3, 0x0f, 0x7f, 0x0f]),
        ("movdqu xmm1, xmm10", &[0xf3, 0x41, 0x0f, 0x6f, 0xca]),
        ("movq xmm1, [rdi]", &[0xf3, 0x0f, 0x7e, 0x0f]),
        ("movq xmm1, xmm2", &[0xf3, 0x0f, 0x7e, 0xca]),
        ("movq [rdi], xmm1", &[0x66, 0x0f, 0xd6, 0x0f]),
        ("movq xmm2, xmm1 (d6)", &[0x66, 0x0f, 0xd6, 0xca]),
        ("movd xmm1, ecx", &[0x66, 0x0f, 0x6e, 0xc9]),
        ("movq xmm1, rcx", &[0x66, 0x48, 0x0f, 0x6e, 0xc9]),
        ("movd xmm1, [rdi]", &[0x66, 0x0f, 0x6e, 0x0f]),
        ("movd ecx, xmm1", &[0x66, 0x0f, 0x7e, 0xc9]),
        ("movq rcx, xmm1", &[0x66, 0x48, 0x0f, 0x7e, 0xc9]),
        ("movd [rdi], xmm1", &[0x66, 0x0f, 0x7e, 0x0f]),
        ("andps xmm1, xmm2", &[0x0f, 0x54, 0xca]),
        ("andnps xmm1, xmm2", &[0x0f, 0x55, 0xca]),
        ("orps xmm1, [rdi]", &[0x0f, 0x56, 0x0f]),
        ("xorps xmm1, xmm2", &[0x0f, 0x57, 0xca]),
        ("xorpd xmm1, xmm1", &[0x66, 0x0f, 0x57, 0xc9]),
        ("pand xmm1, xmm2", &[0x66, 0x0f, 0xdb, 0xca]),
        ("pandn xmm1, [rdi]", &[0x66, 0x0f, 0xdf, 0x0f]),
        ("por xmm1, xmm2", &[0x66, 0x0f, 0xeb, 0xca]),
        ("pxor xmm8, xmm15", &[0x66, 0x45, 0x0f, 0xef, 0xc7]),
        ("paddb xmm1, xmm2", &[0x66, 0x0f, 0xfc, 0xca]),
        ("paddw xmm1, xmm2", &[0x66, 0x0f, 0xfd, 0xca]),
        ("paddd xmm1, [rdi]", &[0x66, 0x0f, 0xfe, 0x0f]),
        ("paddq xmm1, xmm2", &[0x66, 0x0f, 0xd4, 0xca]),
        ("psubb xmm1, xmm2", &[0x66, 0x0f, 0xf8, 0xca]),
        ("psubw xmm1, [rdi]", &[0x66, 0x0f, 0xf9, 0x0f]),
        ("psubd xmm1, xmm2", &[0x66, 0x0f, 0xfa, 0xca]),
        ("psubq xmm1, xmm2", &[0x66, 0x0f, 0xfb, 0xca]),
        ("pcmpeqb xmm1, xmm2", &[0x66, 0x0f, 0x74, 0xca]),
        ("pcmpeqw xmm1, xmm2", &[0x66, 0x0f, 0x75, 0xca]),
        ("pcmpeqd xmm1, [rdi]", &[0x66, 0x0f, 0x76, 0x0f]),
        ("pcmpgtb xmm1, xmm2", &[0x66, 0x0f, 0x64, 0xca]),
        ("pcmpgtw xmm1, [rdi]", &[0x66, 0x0f, 0x65, 0x0f]),
        ("pcmpgtd xmm1, xmm2", &[0x66, 0x0f, 0x66, 0xca]),
        ("pmuludq xmm1, xmm2", &[0x66, 0x0f, 0xf4, 0xca]),
        ("movlpd [rdi], xmm1", &[0x66, 0x0f, 0x13, 0x0f]),
        ("movlps [rdi], xmm9", &[0x44, 0x0f, 0x13, 0x0f]),
        ("interpreted: movlpd xmm1, xmm2 (#UD)", &[0x66, 0x0f, 0x13, 0xca]),
        ("pmuludq xmm1, [rdi]", &[0x66, 0x0f, 0xf4, 0x0f]),
        ("pmuludq xmm9, xmm9", &[0x66, 0x45, 0x0f, 0xf4, 0xc9]),
        ("punpcklbw xmm1, xmm2", &[0x66, 0x0f, 0x60, 0xca]),
        ("punpcklwd xmm1, [rdi]", &[0x66, 0x0f, 0x61, 0x0f]),
        ("punpckldq xmm1, xmm2", &[0x66, 0x0f, 0x62, 0xca]),
        ("punpcklqdq xmm1, xmm2", &[0x66, 0x0f, 0x6c, 0xca]),
        ("punpckhbw xmm1, xmm1", &[0x66, 0x0f, 0x68, 0xc9]),
        ("punpckhwd xmm1, xmm2", &[0x66, 0x0f, 0x69, 0xca]),
        ("punpckhdq xmm1, [rdi]", &[0x66, 0x0f, 0x6a, 0x0f]),
        ("punpckhqdq xmm9, xmm2", &[0x66, 0x44, 0x0f, 0x6d, 0xca]),
        ("packsswb xmm1, xmm2", &[0x66, 0x0f, 0x63, 0xca]),
        ("packuswb xmm1, [rdi]", &[0x66, 0x0f, 0x67, 0x0f]),
        ("packuswb xmm1, xmm1", &[0x66, 0x0f, 0x67, 0xc9]),
        ("packssdw xmm1, xmm2", &[0x66, 0x0f, 0x6b, 0xca]),
        ("pshufd xmm1, xmm2, 0x1b", &[0x66, 0x0f, 0x70, 0xca, 0x1b]),
        ("pshufd xmm1, xmm1, 0x4e", &[0x66, 0x0f, 0x70, 0xc9, 0x4e]),
        ("pshufd xmm1, [rdi], 0xe4", &[0x66, 0x0f, 0x70, 0x0f, 0xe4]),
        ("pshufhw xmm1, xmm2, 0x1b", &[0xf3, 0x0f, 0x70, 0xca, 0x1b]),
        ("pshuflw xmm3, [rdi], 0x93", &[0xf2, 0x0f, 0x70, 0x1f, 0x93]),
        ("psrlw xmm1, 3", &[0x66, 0x0f, 0x71, 0xd1, 0x03]),
        ("psrlw xmm1, 16", &[0x66, 0x0f, 0x71, 0xd1, 0x10]),
        ("psraw xmm9, 15", &[0x66, 0x41, 0x0f, 0x71, 0xe1, 0x0f]),
        ("psraw xmm1, 200", &[0x66, 0x0f, 0x71, 0xe1, 0xc8]),
        ("psllw xmm1, 7", &[0x66, 0x0f, 0x71, 0xf1, 0x07]),
        ("psrld xmm1, 31", &[0x66, 0x0f, 0x72, 0xd1, 0x1f]),
        ("psrad xmm1, 33", &[0x66, 0x0f, 0x72, 0xe1, 0x21]),
        ("pslld xmm1, 0", &[0x66, 0x0f, 0x72, 0xf1, 0x00]),
        ("psrlq xmm1, 63", &[0x66, 0x0f, 0x73, 0xd1, 0x3f]),
        ("psllq xmm1, 64", &[0x66, 0x0f, 0x73, 0xf1, 0x40]),
        ("psrldq xmm1, 5", &[0x66, 0x0f, 0x73, 0xd9, 0x05]),
        ("psrldq xmm1, 16", &[0x66, 0x0f, 0x73, 0xd9, 0x10]),
        ("pslldq xmm1, 15", &[0x66, 0x0f, 0x73, 0xf9, 0x0f]),
        ("pslldq xmm1, 0", &[0x66, 0x0f, 0x73, 0xf9, 0x00]),
        ("pmovmskb ecx, xmm2", &[0x66, 0x0f, 0xd7, 0xca]),
        ("pmovmskb r9, xmm15", &[0x66, 0x45, 0x0f, 0xd7, 0xcf]),
        ("pmovmskb rax, xmm1", &[0x66, 0x48, 0x0f, 0xd7, 0xc1]),
        ("movmskps eax, xmm1", &[0x0f, 0x50, 0xc1]),
        ("movmskps r10, xmm14", &[0x4d, 0x0f, 0x50, 0xd6]),
        ("movmskpd ecx, xmm2", &[0x66, 0x0f, 0x50, 0xca]),
        ("movmskpd rdx, xmm9", &[0x66, 0x49, 0x0f, 0x50, 0xd1]),
        ("interpreted: rcpps xmm1, xmm2", &[0x0f, 0x53, 0xca]),
        ("interpreted: psrlw xmm1, xmm2", &[0x66, 0x0f, 0xd1, 0xca]),
        ("interpreted: 66 0f 73 /4", &[0x66, 0x0f, 0x73, 0xe1, 0x03]),
    ];
    let mut rng = Rng(0x55e0_f0a1_7e57_0012);
    let mut translated = 0;
    for &(text, bytes) in forms {
        for round in 0..300 {
            let mut guest = layout();
            let mut code = bytes.to_vec();
            code.push(0xcc);
            guest.poke(CODE, &code);
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = rng.operand();
            }
            gpr[4] = STACK + 0x1000;
            let at = match rng.below(16) {
                0 => DATA + 1 + rng.below(0x3fe0),
                1 => RO + rng.below(0x100) * 16,
                2 => 0x4000_0000,
                3 => RO - 8,
                _ => DATA + rng.below(0x3fe) * 16,
            };
            gpr[7] = at;
            let mut data = [0u8; 16];
            for b in data.iter_mut() {
                *b = rng.operand() as u8;
            }
            if (DATA..DATA + 0x3ff0).contains(&at) {
                guest.poke(at, &data);
            }
            let s = State {
                gpr,
                rip: CODE,
                rflags: rng.status(),
                xmm: rng.xmm(),
                mxcsr: MXCSR,
                cs: CS64,
            };
            let mut g1 = guest.clone();
            let (want, we) = interpret(&s, &mut g1, 10);
            let mut g2 = guest.clone();
            let mut counts = Counts::default();
            let opt =
                Options { flagm: rng.below(2) == 0, order: order(&mut rng), ..Options::default() };
            let (got, ge) = run_jit(&s, &mut g2, opt, 10, 0, &mut counts);
            assert_eq!(ge, we, "{text} (round {round}): how it stopped, from {s:x?}");
            assert_eq!(got, want, "{text} (round {round}): translated vs interpreted, from {s:x?}");
            if let Some(page) = g2.same(&g1) {
                panic!("{text} (round {round}): memory differs at page {page:#x}, from {s:x?}");
            }
            let aligned = (DATA..DATA + 0x4000).contains(&at) && at % 16 == 0;
            if text.starts_with("interpreted") {
                assert!(counts.interpreted > 0, "{text}: left to the interpreter");
            } else if aligned || !text.contains('[') {
                assert_eq!(counts.interpreted, 0, "{text}: translated");
                translated += 1;
            }
        }
    }
    assert!(translated > forms.len() * 150, "{translated}");
}

/// A binary32 or binary64 value drawn towards the cases SSE and the
/// processor's arithmetic decide differently: NaNs of both kinds and
/// signs with payloads, denormals, infinities, zeros, ties, the edges of
/// int32 and int64, the largest and smallest normals; else any bits.
fn special(rng: &mut Rng, double: bool) -> u64 {
    let (pick, sign) = (rng.below(24), rng.below(2) == 1);
    let s = |v: u64| if sign { v | if double { 1 << 63 } else { 1 << 31 } } else { v };
    let pay = rng.next() & if double { 0x7_ffff_ffff_ffff } else { 0x3f_ffff };
    if double {
        s(match pick {
            0 => 0,
            1 => 0x3ff0_0000_0000_0000,                           // 1
            2 => 0x3ff8_0000_0000_0000,                           // 1.5
            3 => 0x4004_0000_0000_0000,                           // 2.5
            4 => 1 + rng.below(0xf_ffff_ffff_ffff),               // denormal
            5 => 0x0010_0000_0000_0000 + rng.below(4),            // smallest normals
            6 => 0x7fef_ffff_ffff_ffff - rng.below(4),            // largest
            7 => 0x7ff0_0000_0000_0000,                           // infinity
            8 => 0x7ff8_0000_0000_0000 | pay,                     // QNaN
            9 => 0x7ff0_0000_0000_0000 | pay.max(1) & !(1 << 51), // SNaN
            10 => 0x41e0_0000_0000_0000,                          // 2^31
            11 => 0x41df_ffff_ffe0_0000,                          // 2^31 - 0.5
            12 => 0x41e0_0000_0010_0000,                          // 2^31 + 0.5
            13 => 0x43e0_0000_0000_0000,                          // 2^63
            14 => 0x3fe0_0000_0000_0000,                          // 0.5
            15 => 0x0008_0000_0000_0000,                          // half the smallest normal
            16 => 0x3ff0_0000_0000_0001,                          // 1 + ulp
            17 => 0x36a0_0000_0000_0000 + rng.below(1 << 52),     // near single's smallest
            18 => 0x47ef_ffff_e000_0000 + rng.below(1 << 30),     // near single's largest
            _ => rng.next() & 0x7fff_ffff_ffff_ffff,
        })
    } else {
        s(match pick {
            0 => 0,
            1 => 0x3f80_0000,
            2 => 0x3fc0_0000,
            3 => 0x4020_0000,
            4 => 1 + rng.below(0x7f_ffff),
            5 => 0x0080_0000 + rng.below(4),
            6 => 0x7f7f_ffff - rng.below(4),
            7 => 0x7f80_0000,
            8 => 0x7fc0_0000 | pay,
            9 => 0x7f80_0000 | pay.max(1) & !(1 << 22),
            10 => 0x4f00_0000,
            11 => 0x4eff_ffff,
            12 => 0x5f00_0000,
            13 => 0x3f00_0000,
            14 => 0x0040_0000,
            15 => 0x3f80_0001,
            16 => 0x4b80_0000 + rng.below(4), // 2^24 and above
            _ => rng.next() & 0x7fff_ffff,
        })
    }
}

/// A register of `double` or single lanes from `special`, or an integer
/// one (for CVTDQ2PS/PD).
fn special_xmm(rng: &mut Rng, double: bool) -> u128 {
    if rng.below(6) == 0 {
        return u128::from(rng.operand()) | u128::from(rng.operand()) << 64;
    }
    if double {
        u128::from(special(rng, true)) | u128::from(special(rng, true)) << 64
    } else {
        (0..4).fold(0u128, |v, k| v | u128::from(special(rng, false)) << (32 * k))
    }
}

/// MXCSR: each rounding, DAZ and FTZ; the flags already set or not; now
/// and then an exception unmasked (#XM where it is raised).
fn mxcsr(rng: &mut Rng) -> u32 {
    let mut m = 0x1f80 | (rng.below(4) as u32) << 13;
    if rng.below(3) == 0 {
        m |= 1 << 6;
    }
    if rng.below(3) == 0 {
        m |= 1 << 15;
    }
    if rng.below(3) == 0 {
        m |= rng.below(64) as u32;
    }
    if rng.below(8) == 0 {
        m &= !(1 << (7 + rng.below(6)));
    }
    m
}

#[test]
fn fp_forms() {
    // (text, bytes, double lanes): xmm1 and xmm2 (or [rdi]) the sources.
    #[rustfmt::skip]
    let forms: &[(&str, &[u8], bool)] = &[
        ("addss xmm1, xmm2", &[0xf3, 0x0f, 0x58, 0xca], false),
        ("addsd xmm1, xmm2", &[0xf2, 0x0f, 0x58, 0xca], true),
        ("addps xmm1, xmm2", &[0x0f, 0x58, 0xca], false),
        ("addpd xmm1, [rdi]", &[0x66, 0x0f, 0x58, 0x0f], true),
        ("subss xmm1, [rdi]", &[0xf3, 0x0f, 0x5c, 0x0f], false),
        ("subsd xmm1, xmm2", &[0xf2, 0x0f, 0x5c, 0xca], true),
        ("subps xmm1, xmm2", &[0x0f, 0x5c, 0xca], false),
        ("subpd xmm1, xmm2", &[0x66, 0x0f, 0x5c, 0xca], true),
        ("mulss xmm1, xmm2", &[0xf3, 0x0f, 0x59, 0xca], false),
        ("mulsd xmm1, [rdi]", &[0xf2, 0x0f, 0x59, 0x0f], true),
        ("mulps xmm1, [rdi]", &[0x0f, 0x59, 0x0f], false),
        ("mulpd xmm1, xmm2", &[0x66, 0x0f, 0x59, 0xca], true),
        ("divss xmm1, xmm2", &[0xf3, 0x0f, 0x5e, 0xca], false),
        ("divsd xmm1, xmm2", &[0xf2, 0x0f, 0x5e, 0xca], true),
        ("divps xmm1, xmm2", &[0x0f, 0x5e, 0xca], false),
        ("divpd xmm1, xmm2", &[0x66, 0x0f, 0x5e, 0xca], true),
        ("sqrtss xmm1, xmm2", &[0xf3, 0x0f, 0x51, 0xca], false),
        ("sqrtsd xmm1, [rdi]", &[0xf2, 0x0f, 0x51, 0x0f], true),
        ("sqrtps xmm1, xmm2", &[0x0f, 0x51, 0xca], false),
        ("sqrtpd xmm1, xmm2", &[0x66, 0x0f, 0x51, 0xca], true),
        ("minss xmm1, xmm2", &[0xf3, 0x0f, 0x5d, 0xca], false),
        ("minsd xmm1, xmm2", &[0xf2, 0x0f, 0x5d, 0xca], true),
        ("minps xmm1, xmm2", &[0x0f, 0x5d, 0xca], false),
        ("minpd xmm1, [rdi]", &[0x66, 0x0f, 0x5d, 0x0f], true),
        ("maxss xmm1, [rdi]", &[0xf3, 0x0f, 0x5f, 0x0f], false),
        ("maxsd xmm1, xmm2", &[0xf2, 0x0f, 0x5f, 0xca], true),
        ("maxps xmm1, xmm2", &[0x0f, 0x5f, 0xca], false),
        ("maxpd xmm1, xmm2", &[0x66, 0x0f, 0x5f, 0xca], true),
        ("addss xmm9, xmm15", &[0xf3, 0x45, 0x0f, 0x58, 0xcf], false),
        ("cmpeqss xmm1, xmm2", &[0xf3, 0x0f, 0xc2, 0xca, 0], false),
        ("cmpltsd xmm1, xmm2", &[0xf2, 0x0f, 0xc2, 0xca, 1], true),
        ("cmpleps xmm1, xmm2", &[0x0f, 0xc2, 0xca, 2], false),
        ("cmpunordpd xmm1, xmm2", &[0x66, 0x0f, 0xc2, 0xca, 3], true),
        ("cmpneqss xmm1, [rdi]", &[0xf3, 0x0f, 0xc2, 0x0f, 4], false),
        ("cmpnltpd xmm1, xmm2", &[0x66, 0x0f, 0xc2, 0xca, 5], true),
        ("cmpnleps xmm1, [rdi]", &[0x0f, 0xc2, 0x0f, 6], false),
        ("cmpordsd xmm1, xmm2", &[0xf2, 0x0f, 0xc2, 0xca, 7], true),
        ("cmpunordss xmm1, xmm2", &[0xf3, 0x0f, 0xc2, 0xca, 0x0b], false),
        ("cmpeqpd xmm1, xmm2", &[0x66, 0x0f, 0xc2, 0xca, 0], true),
        ("comiss xmm1, xmm2", &[0x0f, 0x2f, 0xca], false),
        ("ucomiss xmm1, [rdi]", &[0x0f, 0x2e, 0x0f], false),
        ("comisd xmm1, [rdi]", &[0x66, 0x0f, 0x2f, 0x0f], true),
        ("ucomisd xmm1, xmm2", &[0x66, 0x0f, 0x2e, 0xca], true),
        ("cvtsi2ss xmm1, ecx", &[0xf3, 0x0f, 0x2a, 0xc9], false),
        ("cvtsi2ss xmm1, rcx", &[0xf3, 0x48, 0x0f, 0x2a, 0xc9], false),
        ("cvtsi2sd xmm1, [rdi]", &[0xf2, 0x0f, 0x2a, 0x0f], true),
        ("cvtsi2sd xmm1, qword [rdi]", &[0xf2, 0x48, 0x0f, 0x2a, 0x0f], true),
        ("cvtss2si ecx, xmm2", &[0xf3, 0x0f, 0x2d, 0xca], false),
        ("cvttss2si rcx, xmm2", &[0xf3, 0x48, 0x0f, 0x2c, 0xca], false),
        ("cvtsd2si rcx, xmm2", &[0xf2, 0x48, 0x0f, 0x2d, 0xca], true),
        ("cvttsd2si ecx, [rdi]", &[0xf2, 0x0f, 0x2c, 0x0f], true),
        ("cvtss2sd xmm1, xmm2", &[0xf3, 0x0f, 0x5a, 0xca], false),
        ("cvtsd2ss xmm1, xmm2", &[0xf2, 0x0f, 0x5a, 0xca], true),
        ("cvtsd2ss xmm1, [rdi]", &[0xf2, 0x0f, 0x5a, 0x0f], true),
        ("cvtps2pd xmm1, xmm2", &[0x0f, 0x5a, 0xca], false),
        ("cvtps2pd xmm1, [rdi]", &[0x0f, 0x5a, 0x0f], false),
        ("cvtpd2ps xmm1, xmm2", &[0x66, 0x0f, 0x5a, 0xca], true),
        ("cvtdq2ps xmm1, xmm2", &[0x0f, 0x5b, 0xca], false),
        ("cvtps2dq xmm1, xmm2", &[0x66, 0x0f, 0x5b, 0xca], false),
        ("cvttps2dq xmm1, [rdi]", &[0xf3, 0x0f, 0x5b, 0x0f], false),
        ("cvtdq2pd xmm1, xmm2", &[0xf3, 0x0f, 0xe6, 0xca], false),
        ("cvttpd2dq xmm1, xmm2", &[0x66, 0x0f, 0xe6, 0xca], true),
        ("cvtpd2dq xmm1, xmm2", &[0xf2, 0x0f, 0xe6, 0xca], true),
        ("interpreted: rsqrtss xmm1, xmm2", &[0xf3, 0x0f, 0x52, 0xca], false),
        ("interpreted: haddps xmm1, xmm2", &[0xf2, 0x0f, 0x7c, 0xca], false),
    ];
    let mut rng = Rng(0xf10a_7f0e_5e5e_0013);
    let (mut fast, mut fell_back, mut xm) = (0u64, 0u64, 0u64);
    for &(text, bytes, double) in forms {
        let mut form_fast = 0;
        for round in 0..2000 {
            let mut guest = layout();
            let mut code = bytes.to_vec();
            // Two of them now and then: the second sees the first's MXCSR
            // flags and results in a chain.
            if rng.below(4) == 0 {
                code.extend_from_slice(bytes);
            }
            code.push(0xcc);
            guest.poke(CODE, &code);
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = rng.operand();
            }
            gpr[4] = STACK + 0x1000;
            if rng.below(2) == 0 {
                gpr[1] = special(&mut rng, double);
            }
            let at = DATA + rng.below(0x3fe) * 16;
            gpr[7] = at;
            let mem = special_xmm(&mut rng, double);
            guest.poke(at, &mem.to_le_bytes());
            let mut xmm = rng.xmm();
            xmm[1] = special_xmm(&mut rng, double);
            xmm[2] = special_xmm(&mut rng, double);
            if rng.below(8) == 0 {
                xmm[2] = xmm[1];
            }
            let s = State {
                gpr,
                rip: CODE,
                rflags: rng.status(),
                xmm,
                mxcsr: mxcsr(&mut rng),
                cs: CS64,
            };
            let mut g1 = guest.clone();
            let (want, we) = interpret(&s, &mut g1, 10);
            let mut g2 = guest.clone();
            let mut counts = Counts::default();
            let opt = Options {
                flagm: rng.below(2) == 0,
                order: order(&mut rng),
                chain: rng.below(2) == 0,
                ..Options::default()
            };
            let (got, ge) = run_jit(&s, &mut g2, opt, 10, 0, &mut counts);
            assert_eq!(ge, we, "{text} (round {round}): how it stopped, from {s:x?}");
            assert_eq!(got, want, "{text} (round {round}): translated vs interpreted, from {s:x?}");
            if let Some(page) = g2.same(&g1) {
                panic!("{text} (round {round}): memory differs at page {page:#x}, from {s:x?}");
            }
            if matches!(we, End::Exit(Exit::Exception { vector: 19, .. })) {
                xm += 1;
            }
            if text.starts_with("interpreted") {
                assert!(counts.interpreted > 0, "{text}: left to the interpreter");
            } else if counts.interpreted == 0 {
                form_fast += 1;
            } else {
                assert!(counts.fallbacks > 0, "{text}: interpreted without a fallback");
                fell_back += 1;
            }
        }
        if !text.starts_with("interpreted") {
            assert!(form_fast > 100, "{text}: {form_fast} of 2000 on the processor's arithmetic");
            fast += form_fast;
        }
    }
    eprintln!(
        "fp_forms: {fast} runs on the processor's arithmetic, {fell_back} fell back, {xm} #XM"
    );
    assert!(fell_back > 1000 && xm > 50, "{fast} fast, {fell_back} fell back, {xm} #XM");
}

/// Register-only flag writers and readers for `flag_liveness` (rax, rcx,
/// rdx, rbx, rbp, rdi), with a load through rsi (which may fault), PUSHF
/// (the interpreter's: an exit that reads every flag) and a short Jcc.
fn flag_insn(rng: &mut Rng, out: &mut Vec<u8>) {
    const REGS: [u8; 6] = [0, 1, 2, 3, 5, 7];
    let mut r = || REGS[rng.below(6) as usize];
    let (d, s) = (r(), r());
    let modrm = 0xc0 | s << 3 | d;
    match rng.below(16) {
        // ADD/OR/ADC/SBB/AND/SUB/XOR/CMP, 64 and 32 bits.
        0..=3 => {
            let op = (rng.below(8) as u8) << 3 | 1;
            if rng.below(2) == 0 {
                out.push(0x48);
            }
            out.extend_from_slice(&[op, modrm]);
        }
        // The same of 8 bits (al, cl, dl, bl).
        4 => out.extend_from_slice(&[(rng.below(8) as u8) << 3, 0xc0 | (s & 3) << 3 | (d & 3)]),
        // An immediate.
        5 => out.extend_from_slice(&[
            0x48,
            0x83,
            0xc0 | (rng.below(8) as u8) << 3 | d,
            rng.below(256) as u8,
        ]),
        // INC, DEC.
        6 => out.extend_from_slice(&[0x48, 0xff, 0xc0 | (rng.below(2) as u8) << 3 | d]),
        // TEST, MOV, LEA (no flags).
        7 => out.extend_from_slice(&[0x48, 0x85, modrm]),
        8 => out.extend_from_slice(&[0x48, 0x89, modrm]),
        9 => out.extend_from_slice(&[0x48, 0x8d, 0x04 | d << 3, s << 3 | 3]),
        // SETcc, CMOVcc.
        10 => out.extend_from_slice(&[0x0f, 0x90 | rng.below(16) as u8, 0xc0 | (d & 3)]),
        11 => out.extend_from_slice(&[0x48, 0x0f, 0x40 | rng.below(16) as u8, modrm]),
        // A load through rsi: mov reg, [rsi].
        12 => out.extend_from_slice(&[0x48, 0x8b, 0x06 | d << 3]),
        // PUSHF; POP reg.
        13 => out.extend_from_slice(&[0x9c, 0x58 | d]),
        // Jcc over a XOR.
        14 => out.extend_from_slice(&[0x70 | rng.below(16) as u8, 0x02, 0x31, modrm]),
        // A shift by an immediate (not a liveness form).
        _ => out.extend_from_slice(&[0x48, 0xc1, 0xe0 | d, 1 + rng.below(63) as u8]),
    }
}

#[test]
fn flag_liveness() {
    // Flags no later instruction of the block reads before another sets
    // them are not computed: translated against interpreted from the
    // same state, every flag exact wherever the block stops (its end, a
    // fault in the middle, the interpreter's PUSHF), and fewer words.
    let mut rng = Rng(0x5eed_f1a6_0000_0001);
    let (mut words_on, mut words_off, mut compared) = (0u64, 0u64, 0u64);
    for round in 0..4000 {
        let mut guest = layout();
        let mut code = Vec::new();
        for _ in 0..1 + rng.below(30) {
            flag_insn(&mut rng, &mut code);
        }
        code.push(0xcc);
        guest.poke(CODE, &code);
        let mut data = vec![0u8; 0x4000];
        for d in data.iter_mut() {
            *d = rng.below(256) as u8;
        }
        guest.poke(DATA, &data);
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.operand();
        }
        // rsi: data, or a missing page now and then (the load faults).
        gpr[6] = if rng.below(8) == 0 { 0x10 } else { DATA + rng.below(0x3ff8) };
        gpr[4] = STACK + 0x1000;
        let s =
            State { gpr, rip: CODE, rflags: rng.status(), xmm: [0; 16], mxcsr: MXCSR, cs: CS64 };
        let (want, we) = interpret(&s, &mut guest.clone(), 2000);
        let program: Vec<String> = code.iter().map(|b| format!("{b:02x}")).collect();
        let (chain, max_insns) = (rng.below(2) == 0, 1 + rng.below(64) as u32);
        for liveness in [true, false] {
            let opt = Options { chain, max_insns, liveness, ..Options::default() };
            let mut c = Counts::default();
            let (got, ge) = run_jit(&s, &mut guest.clone(), opt, 2000, 0, &mut c);
            if we == End::Budget || ge == End::Budget {
                continue;
            }
            assert_eq!(
                ge,
                we,
                "round {round} (liveness {liveness}): how it stopped; {}",
                program.join(" ")
            );
            assert_eq!(
                got,
                want,
                "round {round} (liveness {liveness}): state; {}",
                program.join(" ")
            );
            if liveness {
                words_on += c.words;
                compared += 1;
            } else {
                words_off += c.words;
            }
        }
    }
    eprintln!(
        "flag_liveness: {compared} compared; {words_on} words with liveness, {words_off} without"
    );
    assert!(compared > 3000);
    // Most blocks have a flag result overwritten before it is read.
    assert!(words_on * 100 < words_off * 97, "{words_on} vs {words_off}");
}

/// MOVS and STOS (ROADMAP XT step 2's step 15): REP and single, every
/// size, DF either way, overlapping, counts from 0 past a chunk
/// (`x64emu::exec::REP_CHUNK`), into a read-only or a missing page (a
/// fault in the middle: rsi, rdi and rcx at the faulting element),
/// translated against interpreted, chained and not.
#[test]
fn string_forms() {
    #[rustfmt::skip]
    let forms: &[(&str, &[u8])] = &[
        ("rep movsb", &[0xf3, 0xa4]),
        ("rep movsw", &[0x66, 0xf3, 0xa5]),
        ("rep movsd", &[0xf3, 0xa5]),
        ("rep movsq", &[0xf3, 0x48, 0xa5]),
        ("repne movsd", &[0xf2, 0xa5]),
        ("rep stosb", &[0xf3, 0xaa]),
        ("rep stosw", &[0x66, 0xf3, 0xab]),
        ("rep stosd", &[0xf3, 0xab]),
        ("rep stosq", &[0xf3, 0x48, 0xab]),
        ("movsb", &[0xa4]),
        ("movsq", &[0x48, 0xa5]),
        ("stosw", &[0x66, 0xab]),
        ("stosq", &[0x48, 0xab]),
        ("scasb", &[0xae]),
        ("scasq", &[0x48, 0xaf]),
        ("repne scasb", &[0xf2, 0xae]),
        ("repne scasw", &[0x66, 0xf2, 0xaf]),
        ("repne scasd", &[0xf2, 0xaf]),
        ("repne scasq", &[0xf2, 0x48, 0xaf]),
        ("repe scasb", &[0xf3, 0xae]),
        ("repe scasd", &[0xf3, 0xaf]),
        ("interpreted: repne scasb with fs", &[0x64, 0xf2, 0xae]),
        ("interpreted: rep movsb fs:", &[0x64, 0xf3, 0xa4]),
        ("interpreted: rep stosb, 32-bit addresses", &[0x67, 0xf3, 0xaa]),
    ];
    let mut rng = Rng(0x5770_5a4e_0000_0015);
    let (mut translated, mut faulted, mut chunks) = (0, 0, 0);
    for &(text, bytes) in forms {
        for round in 0..300 {
            let mut guest = layout();
            let mut code = bytes.to_vec();
            // Now and then a second one: the first's registers go on.
            if rng.below(4) == 0 {
                code.extend_from_slice(bytes);
            }
            code.push(0xcc);
            guest.poke(CODE, &code);
            let mut data = vec![0u8; 0x4000];
            for d in data.iter_mut() {
                *d = rng.below(256) as u8;
            }
            guest.poke(DATA, &data);
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = rng.operand();
            }
            gpr[4] = STACK + 0x1000;
            gpr[1] = match rng.below(8) {
                0 => 0,
                1 => 1,
                2 | 3 => rng.below(64),
                4 | 5 => rng.below(3000),
                6 => 4090 + rng.below(12),
                _ => 4096 + rng.below(6000),
            };
            // A SCAS over a run of one byte: rax all that byte (REPE goes
            // on) or another (REPNE goes on), past a chunk at times.
            if text.contains("scas") && rng.below(2) == 0 {
                let b = rng.below(256) as u8;
                guest.poke(DATA, &[b; 0x4000]);
                let a = if text.starts_with("repe") { b } else { b ^ 1 };
                gpr[0] = u64::from(a) * 0x0101_0101_0101_0101;
            }
            gpr[6] = DATA + rng.below(0x4000);
            gpr[7] = match rng.below(8) {
                // Overlapping the source, either side.
                0 => gpr[6] + rng.below(16),
                1 => gpr[6].wrapping_sub(rng.below(16)),
                // The read-only page, a missing one.
                2 => RO + rng.below(0x1000),
                3 => 0x4000_0000 + rng.below(0x100),
                _ => DATA + rng.below(0x4000),
            };
            let mut rflags = rng.status();
            if rng.below(3) == 0 {
                rflags |= DF;
            }
            let s = State { gpr, rip: CODE, rflags, xmm: rng.xmm(), mxcsr: MXCSR, cs: CS64 };
            let mut g1 = guest.clone();
            let (want, we) = interpret(&s, &mut g1, 1_000_000);
            let mut g2 = guest.clone();
            let mut counts = Counts::default();
            let opt = Options {
                flagm: rng.below(2) == 0,
                chain: rng.below(2) == 0,
                order: order(&mut rng),
                ..Options::default()
            };
            let (got, ge) = run_jit(&s, &mut g2, opt, 1_000_000, 0, &mut counts);
            assert_eq!(ge, we, "{text} (round {round}): how it stopped, from {s:x?}");
            assert_eq!(got, want, "{text} (round {round}): translated vs interpreted, from {s:x?}");
            if let Some(page) = g2.same(&g1) {
                panic!("{text} (round {round}): memory differs at page {page:#x}, from {s:x?}");
            }
            let trapped = we == End::Exit(Exit::Exception { vector: 3, error: 0, cr2: None });
            if text.starts_with("interpreted") {
                assert!(counts.interpreted > 0, "{text}: left to the interpreter");
            } else if trapped {
                assert_eq!(counts.interpreted, 0, "{text}: translated");
                translated += 1;
                if s.gpr[1] > x64emu::exec::REP_CHUNK
                    && text.starts_with("rep")
                    && !text.contains("scas")
                {
                    chunks += 1;
                }
            } else {
                faulted += 1;
            }
        }
    }
    eprintln!(
        "string_forms: {translated} translated to the end, {faulted} faulted, {chunks} past a chunk"
    );
    assert!(translated > 1500 && faulted > 500 && chunks > 50, "{translated} {faulted} {chunks}");
}

/// One piece of `flag_forms`' programs.
fn flag_piece(rng: &mut Rng, out: &mut Vec<u8>) {
    match rng.below(12) {
        // PUSHF; POP rbx.
        0 | 1 => out.extend_from_slice(&[0x9c, 0x5b]),
        // PUSH rax; POPF (rax random, TF now and then: the trap after the
        // next instruction).
        2 | 3 => out.extend_from_slice(&[0x50, 0x9d]),
        // Flag writers: ADD (C as x86's), SUB and CMP (C inverted), INC.
        4 => out.extend_from_slice(&[0x48, 0x01, 0xd1]),
        5 => out.extend_from_slice(&[0x48, 0x29, 0xd1]),
        6 => out.extend_from_slice(&[0x39, 0xd1]),
        7 => out.extend_from_slice(&[0xff, 0xc1]),
        // STMXCSR [rdi]; LDMXCSR [rdi+4] (random, a reserved bit now and
        // then: #GP).
        8 => out.extend_from_slice(&[0x0f, 0xae, 0x1f]),
        9 => out.extend_from_slice(&[0x0f, 0xae, 0x57, 0x04]),
        // ADDSS xmm1, xmm2 (PE, the rounding); CVTSS2SI ecx, xmm2.
        10 => out.extend_from_slice(&[0xf3, 0x0f, 0x58, 0xca]),
        _ => out.extend_from_slice(&[0xf3, 0x0f, 0x2d, 0xca]),
    }
}

/// PUSHF, POPF, LDMXCSR and STMXCSR (ROADMAP XT step 2's step 15) among
/// flag writers and floating point: translated against interpreted,
/// RFLAGS whatever C's polarity, TF set by POPF (the interpreter's trap
/// after the next instruction), MXCSR's rounding, masks and PE through
/// x29, a reserved bit's #GP.
#[test]
fn flag_forms() {
    let mut rng = Rng(0xf1a6_57ac_0000_0015);
    let mut compared = 0;
    let (mut traps, mut gps) = (0, 0);
    let mut translated = 0;
    for round in 0..4000 {
        let mut guest = layout();
        let mut code = Vec::new();
        for _ in 0..1 + rng.below(12) {
            flag_piece(&mut rng, &mut code);
        }
        code.push(0xcc);
        guest.poke(CODE, &code);
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.operand();
        }
        gpr[4] = STACK + 0x1000;
        gpr[7] = DATA + rng.below(0x3f0) * 16;
        // The value POPF takes: any bits, TF rarely.
        gpr[0] = rng.next() & !x64emu::flags::TF;
        if rng.below(16) == 0 {
            gpr[0] |= x64emu::flags::TF;
        }
        let mut m = mxcsr(&mut rng);
        if rng.below(16) == 0 {
            m |= 1 << (16 + rng.below(16));
        }
        guest.poke(gpr[7] + 4, &m.to_le_bytes());
        let mut xmm = rng.xmm();
        xmm[1] = special_xmm(&mut rng, false);
        xmm[2] = special_xmm(&mut rng, false);
        let s =
            State { gpr, rip: CODE, rflags: rng.status(), xmm, mxcsr: mxcsr(&mut rng), cs: CS64 };
        let mut g1 = guest.clone();
        let (want, we) = interpret(&s, &mut g1, 1000);
        let mut g2 = guest.clone();
        let mut counts = Counts::default();
        let opt = Options {
            flagm: rng.below(2) == 0,
            chain: rng.below(2) == 0,
            max_insns: 1 + rng.below(64) as u32,
            ..Options::default()
        };
        let (got, ge) = run_jit(&s, &mut g2, opt, 1000, 0, &mut counts);
        let program: Vec<String> = code.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(ge, we, "round {round}: how it stopped; {} from {s:x?}", program.join(" "));
        assert_eq!(got, want, "round {round}: state; {} from {s:x?}", program.join(" "));
        assert!(g2.same(&g1).is_none(), "round {round}: memory; {}", program.join(" "));
        match we {
            End::Exit(Exit::Exception { vector: 1, .. }) => traps += 1,
            End::Exit(Exit::Exception { vector: 13, .. }) => gps += 1,
            _ => {}
        }
        if counts.interpreted == counts.fallbacks {
            translated += 1;
        }
        compared += 1;
    }
    eprintln!("flag_forms: {compared} compared, {translated} translated, {traps} #DB, {gps} #GP");
    assert!(traps > 50 && gps > 50 && translated > 2000, "{translated} {traps} {gps}");
}

/// The return-address stack (ROADMAP XT step 2's step 16): recursion
/// deeper than the stack and not, by direct and indirect calls, whose
/// returns now and then are not the calls' (a return address moved past
/// the call's `nop`, a frame skipped, a return by POP and JMP, a CALL
/// whose address is popped), chained against interpreted with the
/// stack and without: a prediction is taken only when it holds.
/// `mov ecx, K; L: call W; nop; dec ecx; jnz L; int3;
/// W: mov r8d, DEPTH; call R; nop; ret;
/// R: test r8d, r8d; jz B; dec r8d; call R (or through rax); nop; body;
/// ret; B: body; the twist`.
#[test]
fn return_stack() {
    let mut rng = Rng(0x7e70_57ac_0000_0016);
    let mut counts = Counts::default();
    let (mut compared, mut twisted) = (0, 0);
    for round in 0..1500 {
        let rel = |code: &mut Vec<u8>, at: usize, to: usize| {
            let v = to as i32 - (at as i32 + 4);
            code[at..at + 4].copy_from_slice(&v.to_le_bytes());
        };
        let mut code = vec![0xb9];
        code.extend_from_slice(&(1 + rng.below(8) as u32).to_le_bytes());
        let l = code.len();
        code.extend_from_slice(&[0xe8, 0, 0, 0, 0, 0x90, 0xff, 0xc9, 0x0f, 0x85, 0, 0, 0, 0, 0xcc]);
        rel(&mut code, l + 10, l);
        let w = code.len();
        rel(&mut code, l + 1, w);
        code.extend_from_slice(&[0x41, 0xb8]);
        code.extend_from_slice(&(rng.below(40) as u32).to_le_bytes());
        let call_r = code.len();
        code.extend_from_slice(&[0xe8, 0, 0, 0, 0, 0x90, 0xc3]);
        let r = code.len();
        rel(&mut code, call_r + 1, r);
        code.extend_from_slice(&[0x45, 0x85, 0xc0, 0x0f, 0x84, 0, 0, 0, 0, 0x41, 0xff, 0xc8]);
        let jz = r + 5;
        if rng.below(2) == 0 {
            let at = code.len();
            code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
            rel(&mut code, at + 1, r);
        } else {
            // lea rax, [rip + R]; call rax.
            let at = code.len();
            code.extend_from_slice(&[0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xff, 0xd0]);
            rel(&mut code, at + 3, r);
        }
        code.push(0x90);
        for _ in 0..rng.below(4) {
            loop_insn(&mut rng, &mut code);
        }
        code.push(0xc3);
        let base = code.len();
        rel(&mut code, jz, base);
        for _ in 0..rng.below(4) {
            loop_insn(&mut rng, &mut code);
        }
        let twist = rng.below(6);
        if twist != 0 {
            twisted += 1;
        }
        match twist {
            // add qword [rsp], 1 (past the call's nop); ret.
            1 => code.extend_from_slice(&[0x48, 0x83, 0x04, 0x24, 0x01, 0xc3]),
            // pop rax; jmp rax.
            2 => code.extend_from_slice(&[0x58, 0xff, 0xe0]),
            // call +0; pop rax; ret.
            3 => code.extend_from_slice(&[0xe8, 0, 0, 0, 0, 0x58, 0xc3]),
            // add rsp, 8; ret (the caller's frame skipped).
            4 => code.extend_from_slice(&[0x48, 0x83, 0xc4, 0x08, 0xc3]),
            _ => code.push(0xc3),
        }

        let mut guest = layout();
        guest.poke(CODE, &code);
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.operand();
        }
        gpr[7] = DATA + 0x100;
        gpr[4] = STACK + 0x1000;
        let s =
            State { gpr, rip: CODE, rflags: rng.status(), xmm: rng.xmm(), mxcsr: MXCSR, cs: CS64 };
        let mut g1 = guest.clone();
        let (want, we) = interpret(&s, &mut g1, 100_000);
        let mut g2 = guest.clone();
        let opt = Options {
            flagm: rng.below(2) == 0,
            max_insns: 1 + rng.below(16) as u32,
            chain: true,
            ret_stack: rng.below(4) != 0,
            order: order(&mut rng),
            ..Options::default()
        };
        let cap = 64 + rng.below(400);
        let irq = if rng.below(2) == 0 { 1 + rng.below(300) } else { 0 };
        let run = Run { budget: 100_000, cap, irq, collide: rng.below(2) == 0 };
        let (got, ge) = jit_chained(&s, &mut g2, opt, run, &mut counts);
        let program: Vec<String> = code.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(ge, we, "round {round}: how it stopped; {}", program.join(" "));
        assert_eq!(got, want, "round {round}: state; {} from {s:x?}", program.join(" "));
        assert!(g2.same(&g1).is_none(), "round {round}: memory; {}", program.join(" "));
        assert_eq!(we, End::Exit(Exit::Exception { vector: 3, error: 0, cr2: None }));
        compared += 1;
    }
    eprintln!("return_stack: {compared} compared, {twisted} with a twist; {counts:?}");
    assert!(counts.predicted > 10_000 && counts.interpreted == 0, "{counts:?}");

    // fib(15) recursively, with the stack and without: every return but
    // those of an entry's first frames predicted, and what it costs.
    #[rustfmt::skip]
    let fib: &[u8] = &[
        0xb9, 15, 0, 0, 0, 0xe8, 1, 0, 0, 0, 0xcc,
        0x83, 0xf9, 0x02, 0x73, 0x03, 0x89, 0xc8, 0xc3,
        0x51, 0xff, 0xc9, 0xe8, 0xf0, 0xff, 0xff, 0xff, 0x59, 0x50, 0x83, 0xe9, 0x02,
        0xe8, 0xe6, 0xff, 0xff, 0xff, 0x5a, 0x01, 0xd0, 0xc3,
    ];
    let mut guest = layout();
    guest.poke(CODE, fib);
    let mut gpr = [0u64; 16];
    gpr[4] = STACK + 0x1000;
    let s = State { gpr, rip: CODE, rflags: 2, xmm: [0; 16], mxcsr: MXCSR, cs: CS64 };
    let mut each = [(0, 0, 0); 2];
    for (on, e) in each.iter_mut().enumerate() {
        let mut c = Counts::default();
        let opt = Options { chain: true, ret_stack: on == 1, ..Options::default() };
        let run = Run { budget: 1_000_000, cap: 1_000_000, irq: 0, collide: false };
        let (got, end) = jit_chained(&s, &mut guest.clone(), opt, run, &mut c);
        assert_eq!(end, End::Exit(Exit::Exception { vector: 3, error: 0, cr2: None }));
        assert_eq!(got.gpr[0], 610, "fib(15)");
        *e = (c.executed, c.predicted, c.blocks);
    }
    eprintln!(
        "return_stack: fib(15) without the stack {} host instructions in {} entries, with it {} \
         in {} entries, {} returns predicted",
        each[0].0, each[0].2, each[1].0, each[1].2, each[1].1
    );
    assert!(each[0].1 == 0 && each[1].1 > 1500, "{each:?}");
}

// ---- 32-bit code (ROADMAP XT step 4) ------------------------------------------

/// `low` (below 4 GiB), with garbage in the upper half half the time:
/// what a register can hold in 32-bit code (64-bit code left it there),
/// which no 32-bit address, stack slot or branch target may see.
fn upper(rng: &mut Rng, low: u64) -> u64 {
    if rng.below(2) == 0 { low } else { low | rng.next() << 32 }
}

/// Where 32-bit programs' branches land: the second code page, all
/// int3 (as is the first past the program).
const PAD: u64 = CODE + 0x1000;
/// A code page just below 4 GiB, where a relative branch wraps.
const HIGH: u64 = 0xffff_e000;

/// Memory for a 32-bit program at `at`: the code pages int3 but the
/// program; the data's dwords random or addresses in the pad (a CALL
/// through memory lands there), the stack's all addresses in the pad (a
/// RET lands there); a code page below 4 GiB.
fn layout32(rng: &mut Rng, at: u64, code: &[u8]) -> Guest {
    let mut g = layout();
    g.map(HIGH, 1, false, true);
    g.poke(CODE, &[0xcc; 0x2000]);
    g.poke(HIGH, &[0xcc; 0x1000]);
    g.poke(at, code);
    let mut data = vec![0u8; 0x4000];
    for w in data.chunks_mut(4) {
        let v = if rng.below(2) == 0 { PAD + rng.below(0x1000) } else { rng.next() };
        w.copy_from_slice(&(v as u32).to_le_bytes());
    }
    g.poke(DATA, &data);
    let mut ro = vec![0u8; 0x1000];
    for d in ro.iter_mut() {
        *d = rng.below(256) as u8;
    }
    g.poke(RO, &ro);
    let mut stack = vec![0u8; 0x2000];
    for w in stack.chunks_mut(4) {
        w.copy_from_slice(&((PAD + rng.below(0x1000)) as u32).to_le_bytes());
    }
    g.poke(STACK, &stack);
    g
}

/// A random 32-bit thread at `rip`: registers pointing into the data,
/// the read-only page or the pad (branch targets), or random operands,
/// most with garbage upper halves; esp on the stack.
fn state32(rng: &mut Rng, rip: u64) -> State {
    let mut gpr = [0u64; 16];
    for g in gpr.iter_mut() {
        let low = match rng.below(6) {
            0 | 1 => DATA + 0x100 + rng.below(0x3e00),
            2 => PAD + rng.below(0x1000),
            3 => RO + rng.below(0x1000),
            _ => {
                *g = rng.operand();
                continue;
            }
        };
        *g = upper(rng, low);
    }
    let sp = STACK + 0x800 + rng.below(0x800) / 4 * 4;
    gpr[4] = upper(rng, sp);
    let mut rflags = rng.status();
    if rng.below(8) == 0 {
        rflags |= DF;
    }
    State { gpr, rip, rflags, xmm: rng.xmm(), mxcsr: MXCSR, cs: CS32 }
}

/// A 32-bit instruction form: its bytes, whether the translator takes
/// it, where it runs, and a register it needs (number, value).
struct Form32 {
    text: &'static str,
    bytes: &'static [u8],
    translated: bool,
    at: u64,
    reg: Option<(usize, u64)>,
}

const fn f32(text: &'static str, bytes: &'static [u8], translated: bool) -> Form32 {
    Form32 { text, bytes, translated, at: CODE, reg: None }
}

#[rustfmt::skip]
static FORMS32: &[Form32] = &[
    f32("inc eax", &[0x40], true),
    f32("dec ebx", &[0x4b], true),
    f32("inc cx", &[0x66, 0x41], true),
    f32("dec esp", &[0x4c], true),
    f32("push eax", &[0x50], true),
    f32("push esp", &[0x54], true),
    f32("pop ebx", &[0x5b], true),
    f32("pop esp", &[0x5c], true),
    f32("push 0x7f", &[0x6a, 0x7f], true),
    f32("push imm32", &[0x68, 0x78, 0x56, 0x34, 0x92], true),
    f32("push dword [ebx]", &[0xff, 0x33], true),
    f32("push dword [esp+4]", &[0xff, 0x74, 0x24, 0x04], true),
    f32("pushfd", &[0x9c], true),
    f32("popfd", &[0x9d], true),
    f32("leave", &[0xc9], true),
    f32("ret", &[0xc3], true),
    f32("ret 8", &[0xc2, 0x08, 0x00], true),
    f32("call rel32", &[0xe8, 0x0b, 0x10, 0x00, 0x00], true),
    f32("jmp rel32", &[0xe9, 0x2b, 0x10, 0x00, 0x00], true),
    f32("jmp rel8", &[0xeb, 0x30], true),
    f32("jz rel32", &[0x0f, 0x84, 0x40, 0x10, 0x00, 0x00], true),
    f32("jl rel8", &[0x7c, 0x20], true),
    f32("call eax", &[0xff, 0xd0], true),
    f32("jmp ecx", &[0xff, 0xe1], true),
    f32("call dword [ebx]", &[0xff, 0x13], true),
    f32("jmp dword [esi+8]", &[0xff, 0x66, 0x08], true),
    f32("mov eax, [ebx]", &[0x8b, 0x03], true),
    f32("mov [esp+8], ecx", &[0x89, 0x4c, 0x24, 0x08], true),
    f32("mov ah, [edx]", &[0x8a, 0x22], true),
    f32("lea eax, [ebx+ecx*4+0x10]", &[0x8d, 0x44, 0x8b, 0x10], true),
    f32("lea ax, [ebx+ecx]", &[0x66, 0x8d, 0x04, 0x0b], true),
    f32("add eax, [abs32]", &[0x03, 0x05, 0x10, 0x02, 0x00, 0x20], true),
    f32("mov dword [abs32], 0x55", &[0xc7, 0x05, 0x20, 0x02, 0x00, 0x20, 0x55, 0, 0, 0], true),
    f32("add al, 5 (82)", &[0x82, 0xc0, 0x05], true),
    f32("sub byte [ebx], 7 (82)", &[0x82, 0x2b, 0x07], true),
    f32("mov eax, [moffs]", &[0xa1, 0x00, 0x03, 0x00, 0x20], true),
    f32("mov al, [moffs]", &[0xa0, 0x01, 0x03, 0x00, 0x20], true),
    f32("mov [moffs], eax", &[0xa3, 0x04, 0x03, 0x00, 0x20], true),
    f32("mov [moffs], ax", &[0x66, 0xa3, 0x06, 0x03, 0x00, 0x20], true),
    f32("mov [moffs], al", &[0xa2, 0x08, 0x03, 0x00, 0x20], true),
    f32("mov eax, fs:[0x18]", &[0x64, 0xa1, 0x18, 0x00, 0x00, 0x00], true),
    f32("mov ecx, fs:[0]", &[0x64, 0x8b, 0x0d, 0x00, 0x00, 0x00, 0x00], true),
    f32("mov fs:[0], esp", &[0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00], true),
    f32("mov eax, fs:[ebx]", &[0x64, 0x8b, 0x03], true),
    f32("add fs:[0x30], ecx", &[0x64, 0x01, 0x0d, 0x30, 0x00, 0x00, 0x00], true),
    f32("movzx eax, byte [ebx]", &[0x0f, 0xb6, 0x03], true),
    f32("imul eax, ebx", &[0x0f, 0xaf, 0xc3], true),
    f32("mul ebx", &[0xf7, 0xe3], true),
    f32("cmovz eax, [ebx]", &[0x0f, 0x44, 0x03], true),
    f32("setnz [edi]", &[0x0f, 0x95, 0x07], true),
    f32("shl dword [ebx], 3", &[0xc1, 0x23, 0x03], true),
    f32("bt eax, ecx", &[0x0f, 0xa3, 0xc8], true),
    f32("bswap edx", &[0x0f, 0xca], true),
    f32("shld eax, ebx, 7", &[0x0f, 0xa4, 0xd8, 0x07], true),
    f32("shrd [ebx], ecx, 9", &[0x0f, 0xac, 0x0b, 0x09], true),
    f32("shld [ebx], edx, cl", &[0x0f, 0xa5, 0x13], true),
    f32("shrd esi, edi, cl", &[0x0f, 0xad, 0xfe], true),
    f32("shld ax, bx, 3", &[0x66, 0x0f, 0xa4, 0xd8, 0x03], false),
    f32("adc [ebx], eax", &[0x11, 0x03], true),
    f32("sbb [ebx], ecx", &[0x19, 0x0b], true),
    f32("adc dword [ebx], 0 (83 /2)", &[0x83, 0x13, 0x00], true),
    f32("sbb dword [esi+4], 1 (83 /3)", &[0x83, 0x5e, 0x04, 0x01], true),
    f32("adc byte [ebx], al", &[0x10, 0x03], true),
    f32("sbb word [esi], cx", &[0x66, 0x19, 0x0e], true),
    f32("adc dl, bh", &[0x10, 0xfa], true),
    f32("sbb ax, 0x8001", &[0x66, 0x1d, 0x01, 0x80], true),
    f32("adc byte [ebx+1], 0x7f", &[0x80, 0x53, 0x01, 0x7f], true),
    f32("movmskps eax, xmm1", &[0x0f, 0x50, 0xc1], true),
    f32("movmskpd edx, xmm7", &[0x66, 0x0f, 0x50, 0xd7], true),
    f32("shl byte [ebx], cl", &[0xd2, 0x23], true),
    f32("shr dh, cl", &[0xd2, 0xee], true),
    f32("sar word [esi], cl", &[0x66, 0xd3, 0x3e], true),
    f32("ror byte [ebx], cl", &[0xd2, 0x0b], true),
    f32("rol word [ebx], cl", &[0x66, 0xd3, 0x03], true),
    f32("rol ah, cl", &[0xd2, 0xc4], true),
    f32("ror di, cl", &[0x66, 0xd3, 0xcf], true),
    f32("pop dword [ebx]", &[0x8f, 0x03], true),
    f32("pop dword [abs32]", &[0x8f, 0x05, 0x40, 0x02, 0x00, 0x20], true),
    f32("pop dword [esp+8]", &[0x8f, 0x44, 0x24, 0x08], false),
    f32("pop fs:[0]", &[0x64, 0x8f, 0x05, 0x00, 0x00, 0x00, 0x00], true),
    f32("cdq", &[0x99], true),
    f32("cwde", &[0x98], true),
    f32("xchg eax, ebx", &[0x93], true),
    f32("xchg [ebx], eax", &[0x87, 0x03], true),
    f32("lock xadd [ebx], eax", &[0xf0, 0x0f, 0xc1, 0x03], true),
    f32("lock cmpxchg [esi], ecx", &[0xf0, 0x0f, 0xb1, 0x0e], true),
    f32("lock inc dword [ebx]", &[0xf0, 0xff, 0x03], true),
    f32("movsb", &[0xa4], true),
    f32("movsd", &[0xa5], true),
    f32("stosb", &[0xaa], true),
    f32("rep movsd", &[0xf3, 0xa5], true),
    f32("rep stosd", &[0xf3, 0xab], true),
    f32("rep stosw", &[0x66, 0xf3, 0xab], true),
    f32("scasb", &[0xae], true),
    f32("repne scasb", &[0xf2, 0xae], true),
    f32("repne scasw", &[0x66, 0xf2, 0xaf], true),
    f32("repne scasd", &[0xf2, 0xaf], true),
    f32("repe scasd", &[0xf3, 0xaf], true),
    f32("pmuludq xmm0, xmm1", &[0x66, 0x0f, 0xf4, 0xc1], true),
    f32("movlpd [ebx], xmm2", &[0x66, 0x0f, 0x13, 0x13], true),
    f32("movlps [esi+4], xmm0", &[0x0f, 0x13, 0x46, 0x04], true),
    f32("pmuludq xmm3, [ebx]", &[0x66, 0x0f, 0xf4, 0x1b], true),
    f32("movd xmm0, eax", &[0x66, 0x0f, 0x6e, 0xc0], true),
    f32("movd [ebx], xmm1", &[0x66, 0x0f, 0x7e, 0x0b], true),
    f32("movq xmm2, [ebx]", &[0xf3, 0x0f, 0x7e, 0x13], true),
    f32("pxor xmm0, xmm1", &[0x66, 0x0f, 0xef, 0xc1], true),
    f32("addsd xmm0, [ebx]", &[0xf2, 0x0f, 0x58, 0x03], true),
    f32("cvtsi2sd xmm1, eax", &[0xf2, 0x0f, 0x2a, 0xc8], true),
    // An address past 4 GiB wraps: ebx + 0x30000000 is the data.
    Form32 {
        text: "mov eax, [ebx+0x30000000] (wraps)",
        bytes: &[0x8b, 0x83, 0x00, 0x00, 0x00, 0x30],
        translated: true,
        at: CODE,
        reg: Some((3, 0xf000_0100)),
    },
    // A relative branch past 4 GiB wraps into the pad.
    Form32 {
        text: "jmp rel32 (wraps)",
        bytes: &[0xe9, 0x0b, 0x30, 0x00, 0x10],
        translated: true,
        at: HIGH,
        reg: None,
    },
    Form32 {
        text: "call rel32 (wraps)",
        bytes: &[0xe8, 0x0b, 0x30, 0x00, 0x10],
        translated: true,
        at: HIGH,
        reg: None,
    },
    // The interpreter's: no SYSCALL in 32-bit code (#UD), ARPL, PUSHA,
    // POPA, x87, GS, 16-bit addressing, far transfers, BOUND's kin.
    f32("syscall", &[0x0f, 0x05], false),
    f32("arpl", &[0x63, 0xd8], false),
    f32("pushad", &[0x60], false),
    f32("popad", &[0x61], false),
    f32("fld dword [ebx]", &[0xd9, 0x03], false),
    f32("fstp qword [ebx]", &[0xdd, 0x1b], false),
    f32("mov eax, gs:[ebx]", &[0x65, 0x8b, 0x03], false),
    f32("mov eax, [bx]", &[0x67, 0x8b, 0x07], false),
    f32("retf", &[0xcb], false),
    f32("call far ptr", &[0x9a, 0x00, 0x10, 0x00, 0x10, 0x33, 0x00], false),
    f32("jmp far [ebx]", &[0xff, 0x2b], false),
    f32("movsd (a32 in 16 bits)", &[0x67, 0xa5], false),
    f32("movsd fs:", &[0x64, 0xa5], false),
];

/// Enough for a string instruction's every element (the interpreter
/// counts each), as the 64-bit strings' test: a form ends at an int3.
const BUDGET32: u64 = 1_000_000;

/// Each 32-bit form translated (or left to the interpreter, as the list
/// says), run translated and interpreted in 32-bit mode from the same
/// random states: the same registers (r8-r15 untouched), RFLAGS, memory
/// and how it stopped.
#[test]
fn forms_32() {
    let mut rng = Rng(0x3232_3232_0bad_cafe);
    let mut counts = Counts::default();
    let mut ran = 0;
    for form in FORMS32 {
        // Translated or not, as the list says.
        let mut g = layout32(&mut rng, form.at, form.bytes);
        let mut words = vec![0u32; 4096];
        let mut points = vec![Point::default(); 64];
        let opt = Options { m32: true, ..Options::default() };
        let r = translate::translate(&mut g, form.at, &mut words, &mut points, opt);
        assert_eq!(
            matches!(r, Ok(b) if b.insns >= 1),
            form.translated,
            "{}: translated or not ({r:?})",
            form.text
        );
        for round in 0..300 {
            let guest = layout32(&mut rng, form.at, form.bytes);
            let mut s = state32(&mut rng, form.at);
            if let Some((r, v)) = form.reg {
                s.gpr[r] = upper(&mut rng, v);
            }
            if rng.below(2) == 0 {
                // A short string.
                let n = rng.below(70);
                s.gpr[1] = upper(&mut rng, n);
            }
            let (want, we) = interpret(&s, &mut guest.clone(), BUDGET32);
            let opt = Options {
                flagm: rng.below(2) == 0,
                chain: rng.below(2) == 0,
                lse: rng.below(4) != 0,
                order: order(&mut rng),
                ret_stack: rng.below(2) == 0,
                ..Options::default()
            };
            let mut g2 = guest.clone();
            let (got, ge) = run_jit(&s, &mut g2, opt, BUDGET32, 0, &mut counts);
            assert_eq!(ge, we, "{} round {round}: how it stopped, from {s:x?}", form.text);
            assert_eq!(
                got, want,
                "{} round {round}: translated vs interpreted, from {s:x?}",
                form.text
            );
            let mut g1 = guest.clone();
            interpret(&s, &mut g1, BUDGET32);
            assert!(g2.same(&g1).is_none(), "{} round {round}: memory, from {s:x?}", form.text);
            ran += 1;
        }
    }
    eprintln!("forms_32: {ran} runs; {counts:?}");
}

/// Opcodes 32-bit random programs draw from beyond 64-bit code's: INC
/// and DEC (40-4F), PUSHA/POPA, 82, MOV moffs, and FS (64) as a prefix.
const PRIMARY32: &[u8] = &[0x40, 0x43, 0x47, 0x4a, 0x4e, 0x60, 0x61, 0x82, 0xa0, 0xa1, 0xa2, 0xa3];

/// One random 32-bit instruction, or None if it does not decode.
fn random_insn32(rng: &mut Rng) -> Option<Vec<u8>> {
    // Now and then the TEB's own forms: `mov eax, fs:[off]`, `mov
    // fs:[off], ecx`, `add edx, fs:[off]` (what a wrong FS base shows).
    if rng.below(16) == 0 {
        let off = (rng.below(0x200) as u32).to_le_bytes();
        let mut b = match rng.below(3) {
            0 => vec![0x64, 0xa1],
            1 => vec![0x64, 0x89, 0x0d],
            _ => vec![0x64, 0x03, 0x15],
        };
        b.extend_from_slice(&off);
        return Some(b);
    }
    let mut b = Vec::new();
    for (p, byte) in
        [(10, 0x66), (12, 0xf0), (8, 0x64), (40, 0x65), (30, 0xf3), (30, 0xf2), (60, 0x67)]
    {
        if rng.below(p) == 0 {
            b.push(byte);
        }
    }
    match rng.below(10) {
        0 | 1 => {
            b.push(0x0f);
            b.push(SECOND[rng.below(SECOND.len() as u64) as usize]);
        }
        2 => b.push(PRIMARY32[rng.below(PRIMARY32.len() as u64) as usize]),
        _ => b.push(PRIMARY[rng.below(PRIMARY.len() as u64) as usize]),
    }
    let mut modrm = rng.below(256) as u8;
    if modrm >> 6 == 2 && rng.below(2) == 0 {
        modrm &= 0x7f;
    }
    b.push(modrm);
    for _ in 0..10 {
        b.push(match rng.below(4) {
            0 => 0,
            1 => 0xff,
            _ => rng.below(256) as u8,
        });
    }
    let insn = x64emu::decode::decode32(&b).ok()?;
    b.truncate(usize::from(insn.len));
    use x64emu::decode::Map;
    // MOV moffs and an absolute disp32 (mod 00 rm 101): mostly into the
    // data (FS's base among it).
    let abs = match (insn.map, insn.op) {
        (Map::Primary, 0xa0..=0xa3) if insn.pfx & x64emu::decode::ADDRSIZE == 0 => {
            Some(b.len() - 4)
        }
        _ if insn.has_modrm && insn.modrm & 0xc7 == 0x05 && insn.mem.is_some_and(|m| !m.addr16) => {
            let at = b.iter().position(|&x| x == insn.modrm).map(|k| k + 1);
            at.filter(|&k| k + 4 <= b.len())
        }
        _ => None,
    };
    if let Some(at) = abs
        && rng.below(4) != 0
    {
        let a = if insn.seg == x64emu::decode::Seg::Fs {
            rng.below(0x200)
        } else {
            DATA + rng.below(0x3f00)
        };
        b[at..at + 4].copy_from_slice(&(a as u32).to_le_bytes());
    }
    let rel = match (insn.map, insn.op) {
        (Map::Primary, 0x70..=0x7f | 0xeb) => 1,
        (Map::Primary, 0xe8 | 0xe9) | (Map::M0F, 0x80..=0x8f) if insn.pfx & 2 == 0 => 4,
        _ => 0,
    };
    if rel != 0 && rng.below(8) != 0 {
        let at = b.len() - rel;
        b[at] = rng.below(24) as u8;
        for x in &mut b[at + 1..] {
            *x = 0;
        }
    }
    Some(b)
}

/// Programs that cross between the modes at the same addresses: 64-bit
/// code far-returns to 32-bit code at W (`jmp ebx`, ebx = X), X tells
/// the modes apart (`xor eax, eax; inc eax` in 32-bit code is `xor eax,
/// eax; rex nop` in 64-bit code) and in 32-bit code far-returns to
/// 64-bit code at W (`jmp rbx` there), which runs X again as 64-bit code
/// to an int3. The same rips in both modes: blocks keyed by mode, an
/// indirect branch's table per mode.
fn mode_switch_program() -> (Vec<u8>, u64) {
    const W: u64 = CODE + 0x40;
    const X: u64 = CODE + 0x80;
    let mut code = vec![0x90u8; 0x100];
    let w = (W as u32).to_le_bytes();
    // mov dword [rsp-8], W; mov dword [rsp-4], 0x23; sub rsp, 8; retf.
    let start = [
        [0xc7, 0x44, 0x24, 0xf8].as_slice(),
        &w,
        &[0xc7, 0x44, 0x24, 0xfc, 0x23, 0, 0, 0],
        &[0x48, 0x83, 0xec, 0x08, 0xcb],
    ]
    .concat();
    code[..start.len()].copy_from_slice(&start);
    // W: jmp ebx / jmp rbx.
    code[0x40..0x42].copy_from_slice(&[0xff, 0xe3]);
    // X: xor eax, eax; inc eax (rex nop); test eax, eax; jnz Z; int3.
    // Z: push 0x33; push W; retf.
    let x = [
        [0x31, 0xc0, 0x40, 0x90, 0x85, 0xc0, 0x75, 0x01, 0xcc, 0x6a, 0x33, 0x68].as_slice(),
        &w,
        &[0xcb],
    ]
    .concat();
    code[0x80..0x80 + x.len()].copy_from_slice(&x);
    (code, X)
}

/// Runs 32-bit random programs and the mode switches, translated against
/// interpreted: how many disagreed (with the first's report), how many
/// were compared, and the harness's counts.
fn check_32(rounds: u64, seed: u64) -> (u64, u64, Option<String>, Counts) {
    let mut rng = Rng(seed | 1);
    let mut counts = Counts::default();
    let (mut diverged, mut compared, mut first) = (0, 0, None);
    for round in 0..rounds {
        let (code, s, budget) = if round % 8 == 0 {
            // The mode switches (from 64-bit code at CODE).
            let (code, x) = mode_switch_program();
            let mut s = state32(&mut rng, CODE);
            s.cs = CS64;
            s.gpr[3] = x;
            s.gpr[4] = STACK + 0x1000;
            (code, s, 200)
        } else {
            let mut code = Vec::new();
            for _ in 0..1 + rng.below(40) {
                if let Some(i) = random_insn32(&mut rng) {
                    code.extend_from_slice(&i);
                }
            }
            code.push(0xcc);
            (code, state32(&mut rng, CODE), 2000)
        };
        let guest = layout32(&mut rng, CODE, &code);
        let mut g1 = guest.clone();
        let (want, we) = interpret(&s, &mut g1, budget);
        let opt = Options {
            flagm: rng.below(2) == 0,
            max_insns: 1 + rng.below(64) as u32,
            chain: rng.below(2) == 0,
            lse: rng.below(4) != 0,
            order: order(&mut rng),
            fp: rng.below(8) != 0,
            liveness: rng.below(4) != 0,
            ret_stack: rng.below(4) != 0,
            m32: false,
        };
        let irq = if rng.below(4) == 0 { 1 + rng.below(200) } else { 0 };
        let mut g2 = guest.clone();
        let (got, ge) = run_jit(&s, &mut g2, opt, budget, irq, &mut counts);
        if we == End::Budget || ge == End::Budget {
            if we != ge && round % 8 == 0 {
                diverged += 1;
                first.get_or_insert_with(|| format!("round {round}: the mode switches ran on"));
            }
            continue;
        }
        compared += 1;
        let program: Vec<String> = code.iter().take(0x100).map(|b| format!("{b:02x}")).collect();
        let what = if ge != we {
            Some(format!("how it stopped: {ge:x?} against {we:x?}"))
        } else if got != want {
            Some(format!("state: {got:x?} against {want:x?}"))
        } else {
            g2.same(&g1).map(|page| format!("memory at page {page:#x}"))
        };
        if let Some(what) = what {
            diverged += 1;
            first.get_or_insert_with(|| {
                format!("round {round}: {what}; from {s:x?}; program {}", program.join(" "))
            });
        }
    }
    (diverged, compared, first, counts)
}

/// 32-bit random programs (INC/DEC, PUSHA, MOV moffs, FS, 16-bit
/// addressing, far returns and the 64-bit forms' 32-bit meanings among
/// them) and the mode switches, translated (`Options::m32`) against the
/// interpreter's 32-bit mode, chained and not: the same in every way.
#[test]
fn random_programs_32() {
    let env = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok());
    let rounds = env("X64JIT_FUZZ_ROUNDS").unwrap_or(6000);
    let seed = env("X64JIT_FUZZ_SEED").unwrap_or(0x3232_7654_3210_fedc);
    let (diverged, compared, first, counts) = check_32(rounds, seed);
    eprintln!(
        "random_programs_32: {compared} compared; {:.1} host words per guest instruction; \
         {counts:?}",
        counts.words as f64 / counts.translated.max(1) as f64
    );
    assert_eq!(diverged, 0, "{}", first.unwrap_or_default());
    assert!(compared > rounds * 2 / 3, "{compared} of {rounds}");
    assert!(counts.translated > 2 * counts.interpreted, "{counts:?}");
}

/// The comparisons catch what the kernel's side of 32-bit code could get
/// wrong (`Mutant`): each mutation of the harness makes some program
/// disagree with the interpreter.
#[test]
fn mutations_32() {
    for m in [
        Mutant::DecodeAs64,
        Mutant::KeyByRip,
        Mutant::OneTable,
        Mutant::WrongFsBase,
        Mutant::TakeR8R15,
    ] {
        MUTANT.with(|c| c.set(m));
        let (diverged, compared, _, _) = check_32(400, 0x6d75_7461_6e74);
        MUTANT.with(|c| c.set(Mutant::None));
        eprintln!("mutations_32: {m:?}: {diverged} of {compared} diverged");
        assert!(diverged > 0, "{m:?} went unnoticed in {compared} programs");
    }
}

/// The page below 4 GiB, and the one at 4 GiB (the 64-bit half of a
/// WOW64 process, where no 32-bit access may reach).
const TOP: u64 = 0xffff_f000;
const ABOVE: u64 = 0x1_0000_0000;

/// A 32-bit access form near 4 GiB: its bytes, the registers (x86
/// numbers) that hold the address it starts at.
struct Edge {
    text: &'static str,
    bytes: &'static [u8],
    regs: &'static [usize],
}

#[rustfmt::skip]
static EDGES: &[Edge] = &[
    Edge { text: "mov eax, [ebx]", bytes: &[0x8b, 0x03], regs: &[3] },
    Edge { text: "mov [ebx], eax", bytes: &[0x89, 0x03], regs: &[3] },
    Edge { text: "mov ax, [ebx]", bytes: &[0x66, 0x8b, 0x03], regs: &[3] },
    Edge { text: "mov [ebx], cx", bytes: &[0x66, 0x89, 0x0b], regs: &[3] },
    Edge { text: "add [ebx], eax", bytes: &[0x01, 0x03], regs: &[3] },
    Edge { text: "movzx eax, word [ebx]", bytes: &[0x0f, 0xb7, 0x03], regs: &[3] },
    Edge { text: "push dword [ebx]", bytes: &[0xff, 0x33], regs: &[3] },
    Edge { text: "pop dword [ebx]", bytes: &[0x8f, 0x03], regs: &[3] },
    Edge { text: "push eax (esp)", bytes: &[0x50], regs: &[4] },
    Edge { text: "pop eax (esp)", bytes: &[0x58], regs: &[4] },
    Edge { text: "ret (esp)", bytes: &[0xc3], regs: &[4] },
    Edge { text: "call dword [ebx]", bytes: &[0xff, 0x13], regs: &[3] },
    Edge { text: "xchg [ebx], eax", bytes: &[0x87, 0x03], regs: &[3] },
    Edge { text: "lock xadd [ebx], eax", bytes: &[0xf0, 0x0f, 0xc1, 0x03], regs: &[3] },
    Edge { text: "lock cmpxchg [ebx], ecx", bytes: &[0xf0, 0x0f, 0xb1, 0x0b], regs: &[3] },
    Edge { text: "lock or [ebx], eax", bytes: &[0xf0, 0x09, 0x03], regs: &[3] },
    Edge { text: "movd xmm0, [ebx]", bytes: &[0x66, 0x0f, 0x6e, 0x03], regs: &[3] },
    Edge { text: "movq xmm0, [ebx]", bytes: &[0xf3, 0x0f, 0x7e, 0x03], regs: &[3] },
    Edge { text: "movq [ebx], xmm1", bytes: &[0x66, 0x0f, 0xd6, 0x0b], regs: &[3] },
    Edge { text: "addsd xmm0, [ebx]", bytes: &[0xf2, 0x0f, 0x58, 0x03], regs: &[3] },
    Edge { text: "movups xmm0, [ebx]", bytes: &[0x0f, 0x10, 0x03], regs: &[3] },
    Edge { text: "movdqu xmm2, [ebx]", bytes: &[0xf3, 0x0f, 0x6f, 0x13], regs: &[3] },
    Edge { text: "movups [ebx], xmm0", bytes: &[0x0f, 0x11, 0x03], regs: &[3] },
    Edge { text: "movdqa xmm0, [ebx]", bytes: &[0x66, 0x0f, 0x6f, 0x03], regs: &[3] },
    Edge { text: "movsd (esi)", bytes: &[0xa5], regs: &[6] },
    Edge { text: "movsd (edi)", bytes: &[0xa5], regs: &[7] },
    Edge { text: "movsw (esi, edi)", bytes: &[0x66, 0xa5], regs: &[6, 7] },
    Edge { text: "stosd", bytes: &[0xab], regs: &[7] },
    Edge { text: "stosw", bytes: &[0x66, 0xab], regs: &[7] },
    Edge { text: "rep movsd", bytes: &[0xf3, 0xa5], regs: &[6, 7] },
    Edge { text: "rep stosd", bytes: &[0xf3, 0xab], regs: &[7] },
    Edge { text: "rep movsb", bytes: &[0xf3, 0xa4], regs: &[6] },
];

/// Memory for an `Edge`: `layout32`'s, the page below 4 GiB (writable)
/// and the one at 4 GiB (writable, as a WOW64 process's 64-bit data may
/// be) with random bytes; the null page unmapped, as Windows keeps the
/// first 64 KiB, so an access that wraps faults at address 0 (the
/// translation's alignment and page-crossing tests fault there too).
fn layout_edges(rng: &mut Rng, code: &[u8]) -> Guest {
    let mut g = layout32(rng, CODE, code);
    g.map(TOP, 1, true, false);
    g.map(ABOVE, 1, true, false);
    for page in [TOP, ABOVE] {
        let bytes: Vec<u8> = (0..PAGE).map(|_| rng.below(256) as u8).collect();
        g.poke(page, &bytes);
    }
    g
}

/// Runs the edge forms from addresses in the last 16 bytes below 4 GiB
/// (and the first above 0 for a string going down), translated against
/// interpreted: how many disagreed, with the first's report.
fn check_edges(rounds: u64) -> (u64, Option<String>, Counts) {
    let mut rng = Rng(0x4_0000_0000_1157);
    let mut counts = Counts::default();
    let (mut diverged, mut first) = (0, None);
    let mut forms = Vec::new();
    for form in EDGES {
        let mut code = form.bytes.to_vec();
        code.push(0xcc);
        for round in 0..rounds {
            let guest = layout_edges(&mut rng, &code);
            let mut s = state32(&mut rng, CODE);
            for &r in form.regs {
                let at = ABOVE - 1 - rng.below(16);
                s.gpr[r] = upper(&mut rng, at);
            }
            // A string's count: a few elements, up or down.
            let n = rng.below(6);
            s.gpr[1] = upper(&mut rng, n);
            let (want, we) = interpret(&s, &mut guest.clone(), BUDGET32);
            let opt = Options {
                flagm: rng.below(2) == 0,
                chain: rng.below(2) == 0,
                lse: rng.below(4) != 0,
                order: order(&mut rng),
                ..Options::default()
            };
            let mut g1 = guest.clone();
            interpret(&s, &mut g1, BUDGET32);
            let mut g2 = guest.clone();
            let (got, ge) = run_jit(&s, &mut g2, opt, BUDGET32, 0, &mut counts);
            let what = if ge != we {
                Some(format!("how it stopped: {ge:x?} against {we:x?}"))
            } else if got != want {
                Some(format!("state: {got:x?} against {want:x?}"))
            } else {
                g2.same(&g1).map(|page| format!("memory at page {page:#x}"))
            };
            if let Some(what) = what {
                diverged += 1;
                if !forms.contains(&form.text) {
                    forms.push(form.text);
                }
                first.get_or_insert_with(|| {
                    format!("{} round {round}: {what}; from {s:x?}", form.text)
                });
            }
        }
    }
    let first = first.map(|f| format!("forms {forms:?}; the first: {f}"));
    (diverged, first, counts)
}

/// 32-bit accesses that start in the last bytes below 4 GiB and run past
/// it wrap to address 0 translated as interpreted (x64emu's `Linear`, the
/// processor's behaviour): never a byte at 4 GiB. Ordered accesses and
/// atomics get there by their alignment fault (a straddling access
/// crosses a 16-byte boundary), plain ones (string elements, unaligned
/// 16-byte loads and stores) by their own test.
#[test]
fn accesses_across_4_gib() {
    let (diverged, first, counts) = check_edges(200);
    eprintln!("accesses_across_4_gib: {counts:?}");
    assert_eq!(diverged, 0, "{}", first.unwrap_or_default());
}

/// The edges' mutation: on a processor that let unaligned ordered
/// accesses and atomics through, the straddling ones would reach past 4
/// GiB, which the comparison sees.
#[test]
fn accesses_across_4_gib_mutation() {
    MUTANT.with(|c| c.set(Mutant::AlignLax));
    let (diverged, _, _) = check_edges(40);
    MUTANT.with(|c| c.set(Mutant::None));
    eprintln!("accesses_across_4_gib_mutation: {diverged} diverged");
    assert!(diverged > 0, "AlignLax went unnoticed");
}

/// A loop of unaligned accesses (a load, a read-modify-write, a 16-bit
/// store, a push from memory) moving 7 bytes on each pass; `esi` counts.
const UNALIGNED_LOOP: &[u8] = &[
    0x8b, 0x43, 0x01, // mov eax, [ebx+1]
    0x01, 0x43, 0x05, // add [ebx+5], eax
    0x66, 0x89, 0x4b, 0x09, // mov [ebx+9], cx
    0xff, 0x73, 0x0d, // push dword [ebx+13] (qword in 64-bit code)
    0x58, // pop eax
    0x83, 0xc3, 0x07, // add ebx, 7
    0xff, 0xce, // dec esi
    0x75, 0xeb, // jnz to the top
    0xcc,
];

/// The accesses `UNALIGNED_LOOP` makes in a pass.
const UNALIGNED_ACCESSES: u64 = 4;

/// Runs `UNALIGNED_LOOP` in both modes, translated (chained or not)
/// against interpreted, from random addresses: in 64-bit code in the
/// data, in 32-bit code also running up to and past 4 GiB (where the
/// plain accesses' own test sends them to the interpreter, which wraps
/// them to address 0 and faults there). How many runs disagreed, the
/// first's report, and the counts.
fn check_unaligned(rounds: u64) -> (u64, Option<String>, Counts) {
    let mut rng = Rng(0x0a11_9e0d_f1c5);
    let mut counts = Counts::default();
    let (mut diverged, mut first) = (0, None);
    for round in 0..rounds {
        let m32 = round % 2 == 1;
        let passes = 1 + rng.below(12);
        let (guest, mut s) = if m32 {
            let g = layout_edges(&mut rng, UNALIGNED_LOOP);
            let mut s = state32(&mut rng, CODE);
            let at = if rng.below(2) == 0 {
                ABOVE - 13 - rng.below(7 * passes + 8)
            } else {
                DATA + 0x100 + rng.below(0x1000)
            };
            s.gpr[3] = upper(&mut rng, at);
            (g, s)
        } else {
            let mut g = layout();
            g.poke(CODE, UNALIGNED_LOOP);
            let mut s = state32(&mut rng, CODE);
            s.cs = CS64;
            s.gpr[3] = DATA + 0x100 + rng.below(0x1000);
            s.gpr[4] = STACK + 0x800 + rng.below(0x800) / 8 * 8;
            (g, s)
        };
        s.gpr[6] = passes;
        let (want, we) = interpret(&s, &mut guest.clone(), BUDGET32);
        let mut g1 = guest.clone();
        interpret(&s, &mut g1, BUDGET32);
        let opt = Options {
            chain: round % 4 >= 2,
            lse: rng.below(2) == 0,
            order: order(&mut rng),
            ..Options::default()
        };
        let mut g2 = guest.clone();
        let (got, ge) = run_jit(&s, &mut g2, opt, BUDGET32, 0, &mut counts);
        let what = if ge != we {
            Some(format!("how it stopped: {ge:x?} against {we:x?}"))
        } else if got != want {
            Some(format!("state: {got:x?} against {want:x?}"))
        } else {
            g2.same(&g1).map(|page| format!("memory at page {page:#x}"))
        };
        if let Some(what) = what {
            diverged += 1;
            first.get_or_insert_with(|| format!("round {round}: {what}; from {s:x?}"));
        }
    }
    (diverged, first, counts)
}

/// An instruction whose ordered access took an alignment fault is
/// translated again with plain accesses (`Code::plain`): it faults once
/// per run, not at each pass, and still runs as the interpreter does
/// (the barriers keep the order, the 4 GiB wrap its test).
#[test]
fn unaligned_fixups() {
    let rounds = 400;
    let (diverged, first, counts) = check_unaligned(rounds);
    eprintln!("unaligned_fixups: {counts:?}");
    assert_eq!(diverged, 0, "{}", first.unwrap_or_default());
    assert!(counts.aligns > 0, "no access was unaligned");
    assert!(
        counts.aligns <= UNALIGNED_ACCESSES * rounds,
        "{} alignment faults in {rounds} runs: the fixups do not hold",
        counts.aligns
    );
}

/// Its mutation: without the fixups every pass faults again.
#[test]
fn unaligned_fixups_mutation() {
    MUTANT.with(|c| c.set(Mutant::NoFixup));
    let rounds = 100;
    let (diverged, _, counts) = check_unaligned(rounds);
    MUTANT.with(|c| c.set(Mutant::None));
    eprintln!("unaligned_fixups_mutation: {} alignment faults", counts.aligns);
    assert_eq!(diverged, 0);
    assert!(counts.aligns > UNALIGNED_ACCESSES * rounds, "NoFixup went unnoticed");
}
