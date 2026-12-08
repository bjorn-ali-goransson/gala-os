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
//!   before a block is recorded. Its memory is not reused while the
//!   process lives: when it is full, new code goes to the interpreter (a
//!   named limit until ROADMAP XT step 2's epochs).
//! - **A call into translated code** (`call`): the thread's x64
//!   registers go into a `TrapFrame` (`regs`' register map) which
//!   `entry`'s `gala_aarch64_jit_call` enters EL0 with, its own registers
//!   saved below the current stack pointer; the block's exit (an `svc` of
//!   `regs::exit`, a data abort) saves its frame below them, which is how
//!   the vectors tell it (`is_call_frame`) and return it to the call. An
//!   IRQ taken in translated code is handled as any (the tick preempts
//!   it) but runs no user-return hook: the registers are mid-block.
//! - **The loop** (`run`, the interpreter's `GuestSpace::run_translated`):
//!   the block at rip (translated on its first run), entered, its exit
//!   taken back into the interpreter's `Cpu`; what a block leaves to the
//!   interpreter runs there one instruction at a time; a system call or an
//!   exception goes back to the interpreter's loop, which hands it to the
//!   NT layer as it does its own; the user-return hook runs between
//!   budgets, as for interpreted code.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use ::x64jit::regs::{self, FlagState, exit};
use ::x64jit::translate::{self, Code, Options, Point, Refused};
use x64emu::{Cpu, Exit};

use super::interrupts::{
    EC_DATA_ABORT_LOWER, EC_INSTRUCTION_ABORT_LOWER, EC_SVC64, TRAP_FRAME_SIZE, TrapFrame,
};
use super::paging::{UserMapper, alloc_table};
use super::syscall::UserRegs;
use crate::arch::user_space::SpaceLock;
use crate::arch::x64_interp::JitWork;
use crate::mm::PAGE_SIZE;
use crate::mm::frame::Frame;
use crate::mm::heap::TryVec;
use crate::mm::paging::USER_END;

/// The code cache's first page: just above the user half.
pub const BASE: u64 = USER_END;
/// The most pages a cache grows to (16 MiB of code).
const MAX_PAGES: usize = 4096;
const WORDS_PER_PAGE: usize = PAGE_SIZE as usize / 4;
/// The translator's buffers: a block's words and points.
const SCRATCH_WORDS: usize = 4096;
const MAX_INSNS: usize = 64;

const OFF: u8 = 0;
const ON: u8 = 1;
/// `x64jit=`: off (the default: the interpreter alone) or on.
static MODE: AtomicU8 = AtomicU8::new(OFF);

/// `x64jit=<on|off>` from the command line.
pub fn set_mode(text: &str) {
    let mode = match text {
        "on" => ON,
        "off" => OFF,
        _ => {
            crate::warn!("x64jit: unknown mode {text:?} (on, off); the JIT stays off");
            return;
        }
    };
    MODE.store(mode, Ordering::Relaxed);
    crate::info!("x64jit: {text}");
}

fn enabled() -> bool {
    MODE.load(Ordering::Relaxed) == ON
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
    let mut frame = enter_frame(&cpu, va);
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
    crate::info!(
        "x64jit: EL0 probe: the stub at {va:#x} returned by svc #{imm:#x} (x0 41 -> 42); FlagM {}",
        if options().flagm { "yes" } else { "no (CFINV emulated)" }
    );
}

/// Whether the processor has FEAT_FlagM (ID_AA64ISAR0_EL1.TS: CFINV).
fn options() -> Options {
    let flagm = (super::cpu::id_isar().0 >> 52) & 0xf != 0;
    Options { flagm, max_insns: MAX_INSNS as u32 }
}

// ---- the code cache --------------------------------------------------------

/// `Cache::by_rip`'s index of a rip whose first instruction the
/// translator leaves to the interpreter.
const INTERPRETED: u32 = u32::MAX;

/// A block in the cache.
#[derive(Clone, Copy, Debug)]
struct Rec {
    rip: u64,
    /// Its first word, from `BASE`.
    host: u32,
    words: u32,
    insns: u32,
    /// Its first point in `Cache::points`.
    points: u32,
}

/// A space's translated code (`UserSpace::jit`).
pub struct Cache {
    /// The code pages, mapped from `BASE` in order (owned here: their
    /// leaves are borrowed, so the space's teardown leaves them).
    pages: Vec<Frame>,
    /// Words used from `BASE`.
    used: usize,
    /// In host order (`used` grows).
    blocks: Vec<Rec>,
    /// (rip, index in `blocks`), by rip.
    by_rip: Vec<(u64, u32)>,
    points: Vec<Point>,
    scratch: Vec<u32>,
    scratch_points: Vec<Point>,
    /// No room left: new code is interpreted.
    full: bool,
}

/// Where a thread goes on at a rip.
pub(in crate::arch) enum Found {
    Block { va: u64, index: u32 },
    Interpret,
}

/// The guest's code as the translator reads it: from the pages the
/// program may execute (the software bit of an emulated space).
struct Fetch<'a> {
    mapper: &'a mut UserMapper,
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
}

impl Cache {
    pub const fn new() -> Self {
        Cache {
            pages: Vec::new(),
            used: 0,
            blocks: Vec::new(),
            by_rip: Vec::new(),
            points: Vec::new(),
            scratch: Vec::new(),
            scratch_points: Vec::new(),
            full: false,
        }
    }

    /// The block at `rip`, translated now if it is not yet.
    pub(in crate::arch) fn find(
        &mut self,
        mapper: &mut UserMapper,
        rip: u64,
        work: &mut JitWork,
    ) -> Found {
        if let Ok(i) = self.by_rip.binary_search_by_key(&rip, |e| e.0) {
            let index = self.by_rip[i].1;
            if index == INTERPRETED {
                return Found::Interpret;
            }
            let b = self.blocks[index as usize];
            return Found::Block { va: BASE + u64::from(b.host) * 4, index };
        }
        if self.full {
            work.no_room += 1;
            return Found::Interpret;
        }
        match self.translate(mapper, rip, work) {
            Some(index) => {
                let b = self.blocks[index as usize];
                Found::Block { va: BASE + u64::from(b.host) * 4, index }
            }
            None => Found::Interpret,
        }
    }

    /// Translates the block at `rip` into the cache: its index, or None
    /// (the interpreter runs the instruction).
    fn translate(&mut self, mapper: &mut UserMapper, rip: u64, work: &mut JitWork) -> Option<u32> {
        if !self.scratch_ready() {
            work.no_room += 1;
            return None;
        }
        let block = match translate::translate(
            &mut Fetch { mapper },
            rip,
            &mut self.scratch,
            &mut self.scratch_points,
            options(),
        ) {
            Ok(b) => b,
            Err(Refused::Interpret(stop)) => {
                ledger_row(&stop, rip);
                // Remembered: the interpreter runs it from now on.
                if self.by_rip.try_reserve(1).is_ok() {
                    let at = self.by_rip.partition_point(|e| e.0 < rip);
                    let _ = self.by_rip.try_insert(at, (rip, INTERPRETED));
                }
                return None;
            }
            // The interpreter raises the fault.
            Err(Refused::Fetch) => return None,
            Err(Refused::NoRoom) => {
                crate::warn!("x64jit: no room to translate one instruction at {rip:#x}");
                work.no_room += 1;
                return None;
            }
        };
        if let Some(stop) = &block.stop {
            ledger_row(stop, rip + u64::from(block.guest_len));
        }
        // Room in the records first, so a failure leaves nothing half done.
        let insns = block.insns as usize;
        if self.blocks.try_reserve(1).is_err()
            || self.by_rip.try_reserve(1).is_err()
            || self.points.try_reserve(insns).is_err()
        {
            work.no_room += 1;
            return None;
        }
        let Some(start) = self.place(mapper, block.words) else {
            work.no_room += 1;
            return None;
        };
        let index = self.blocks.len() as u32;
        let rec = Rec {
            rip,
            host: start as u32,
            words: block.words as u32,
            insns: block.insns,
            points: self.points.len() as u32,
        };
        // Reserved above: none of these allocates.
        let _ = self.points.try_extend_from_slice(&self.scratch_points[..insns]);
        let _ = self.blocks.try_push(rec);
        let at = self.by_rip.partition_point(|e| e.0 < rip);
        let _ = self.by_rip.try_insert(at, (rip, index));
        work.blocks += 1;
        work.translated += u64::from(block.insns);
        work.words += block.words as u64;
        Some(index)
    }

    /// Puts the scratch buffer's first `words` in the cache: where they
    /// start (in words from `BASE`), written and synced for instruction
    /// fetch; None if the cache is full or memory short.
    fn place(&mut self, mapper: &mut UserMapper, words: usize) -> Option<usize> {
        let start = self.used;
        let end = start + words;
        if end > MAX_PAGES * WORDS_PER_PAGE {
            self.full = true;
            crate::warn!(
                "x64jit: the code cache is full ({} KiB, {} blocks): new code is interpreted",
                MAX_PAGES * PAGE_SIZE as usize / 1024,
                self.blocks.len()
            );
            return None;
        }
        if !self.grow(mapper, end.div_ceil(WORDS_PER_PAGE)) {
            return None;
        }
        // The words through the frames' HHDM alias, page by page, each
        // piece synced for instruction fetch.
        let mut at = start;
        while at < end {
            let page = at / WORDS_PER_PAGE;
            let off = at % WORDS_PER_PAGE;
            let take = (WORDS_PER_PAGE - off).min(end - at);
            let dst = crate::mm::hhdm_offset() + self.pages[page].start() + off as u64 * 4;
            let src = &self.scratch[at - start..at - start + take];
            // SAFETY: the frame is the cache's own (allocated by `grow`,
            // HHDM-mapped RAM); its words from `off` on hold no block yet,
            // so no thread runs them (a block is recorded after this
            // write and its sync).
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
        self.used = end;
        Some(start)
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
    /// NEXT: where it starts (`probe`).
    pub(in crate::arch) fn place_probe(&mut self, mapper: &mut UserMapper) -> Option<u64> {
        use ::x64jit::a64::{W, add_imm, movz, svc};
        if !self.scratch_ready() {
            return None;
        }
        let words = [
            add_imm(W::X64, regs::gpr(0), regs::gpr(0), 1),
            movz(W::X64, regs::RIP, PROBE_RIP as u32, 0),
            svc(exit::NEXT),
        ];
        self.scratch[..words.len()].copy_from_slice(&words);
        self.place(mapper, words.len()).map(|start| BASE + start as u64 * 4)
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
    pub(in crate::arch) fn locate(&self, index: u32, pc: u64) -> Option<(u64, Point, u32)> {
        let b = self.blocks.get(index as usize)?;
        let word = (pc.checked_sub(BASE)? / 4).checked_sub(u64::from(b.host))?;
        if word >= u64::from(b.words) {
            return None;
        }
        let points = &self.points[b.points as usize..(b.points + b.insns) as usize];
        let p = *translate::locate(points, word as u32)?;
        let before = points.partition_point(|q| q.host < p.host) as u32;
        Some((b.rip + u64::from(p.guest), p, before))
    }

    /// Block `index`'s rip and instruction count.
    pub(in crate::arch) fn block(&self, index: u32) -> Option<(u64, u32)> {
        self.blocks.get(index as usize).map(|b| (b.rip, b.insns))
    }

    /// The block whose code holds `pc`, by its rip: what the state dump
    /// and the crash report name for a thread in translated code.
    pub fn guest_rip_of(&self, pc: u64) -> Option<u64> {
        let word = u32::try_from(pc.checked_sub(BASE)? / 4).ok()?;
        let i = self.blocks.partition_point(|b| b.host <= word).checked_sub(1)?;
        self.locate(i as u32, pc).map(|(rip, _, _)| rip)
    }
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
        for frame in self.pages.drain(..) {
            let _ = crate::mm::free_frame(frame);
        }
    }
}

/// A ledger row for an instruction a block leaves to the interpreter
/// (`x64jit 0f a2 interpreted`), counted per opcode as the interpreter's
/// own gaps are.
fn ledger_row(stop: &translate::Stop, rip: u64) {
    let mut name = [0u8; 40];
    let n = crate::arch::x64_interp::insn_name("x64jit", &stop.bytes, stop.len, &mut name);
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

/// The frame that enters a block at `va` with the thread's state.
fn enter_frame(cpu: &Cpu, va: u64) -> TrapFrame {
    let mut w = [0u64; UserRegs::WORDS];
    w[..16].copy_from_slice(&cpu.gpr);
    w[regs::TEB.0 as usize] = cpu.gs_base;
    let f = regs::from_rflags(cpu.rflags());
    w[regs::OTHER.0 as usize] = f.other;
    w[regs::AF_SRC.0 as usize] = f.af_src;
    w[regs::PF_SRC.0 as usize] = f.pf_src;
    // sp unused; pc the block; PSTATE EL0t, interrupts unmasked, NZCV.
    (w[31], w[32], w[33]) = (0, va, f.nzcv);
    TrapFrame::to_user(UserRegs::from_words(&w))
}

/// The thread's state from an exit's frame: x0-x15, and RFLAGS with C in
/// x86's sense unless `inverted`.
fn leave_frame(cpu: &mut Cpu, frame: &TrapFrame, inverted: bool) {
    let w = frame.user_regs().to_words();
    cpu.gpr.copy_from_slice(&w[..16]);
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
/// (the module's comment): None when the JIT is off.
pub fn run(
    space: &SpaceLock,
    cpu: &mut Cpu,
    budget: u64,
    work: &mut JitWork,
    interpret: &mut dyn FnMut(&mut Cpu) -> Exit,
) -> Option<Exit> {
    if !enabled() {
        return None;
    }
    probe(space);
    let mut left = budget;
    // One instruction in the interpreter; an exit other than the budget's
    // ends the run.
    let mut one = |cpu: &mut Cpu, work: &mut JitWork, left: &mut u64| {
        work.interpreted += 1;
        *left = left.saturating_sub(1);
        match interpret(cpu) {
            Exit::Budget => None,
            e => Some(e),
        }
    };
    while left > 0 {
        // The trap flag: the interpreter traps after each instruction.
        if cpu.rflags() & x64emu::flags::TF != 0 {
            if let Some(e) = one(cpu, work, &mut left) {
                return Some(e);
            }
            continue;
        }
        let found = {
            let mut s = space.lock();
            s.jit_find(cpu.rip, work)
        };
        let Found::Block { va, index } = found else {
            if let Some(e) = one(cpu, work, &mut left) {
                return Some(e);
            }
            continue;
        };
        let mut frame = enter_frame(cpu, va);
        super::x64::running_block(cpu.rip);
        call(&mut frame);
        work.entries += 1;
        let (rip, insns) = space.lock().jit_block(index).unwrap_or((cpu.rip, 0));
        let w = frame.user_regs().to_words();
        let pc = frame.ip();
        match u64::from(frame.vector()) {
            EC_SVC64 => {
                let imm = (frame.error_code() & 0xffff) as u16;
                leave_frame(cpu, &frame, false);
                cpu.rip = w[regs::RIP.0 as usize];
                work.retired += u64::from(insns);
                left = left.saturating_sub(u64::from(insns).max(1));
                match imm {
                    exit::NEXT => {}
                    exit::INTERP => {
                        if let Some(e) = one(cpu, work, &mut left) {
                            return Some(e);
                        }
                    }
                    exit::SYSCALL => {
                        // As the interpreter's SYSCALL: rcx the rip after
                        // it, r11 the flags.
                        cpu.gpr[x64emu::cpu::RCX] = cpu.rip;
                        cpu.gpr[11] = cpu.rflags();
                        cpu.stats.syscalls += 1;
                        return Some(Exit::Syscall);
                    }
                    exit::EXC => {
                        cpu.stats.exceptions += 1;
                        let vector = w[regs::SCRATCH.0 as usize] as u8;
                        return Some(Exit::Exception { vector, error: 0, cr2: None });
                    }
                    _ => {
                        return Some(broken(cpu, &frame, rip, "an exit it has no use for"));
                    }
                }
            }
            EC_DATA_ABORT_LOWER => {
                let Some((at, point, before)) = space.lock().jit_locate(index, pc) else {
                    return Some(broken(cpu, &frame, rip, "a data abort outside its block"));
                };
                // Its memory accesses come first: x0-x15 and the flags
                // are the instruction's starting state.
                leave_frame(cpu, &frame, point.inverted);
                cpu.rip = at;
                work.retired += u64::from(before);
                left = left.saturating_sub(u64::from(before).max(1));
                let iss = frame.error_code();
                let dfsc = iss & 0x3f;
                if dfsc == DFSC_ALIGNMENT {
                    // An unaligned ordered access: the interpreter's.
                    work.unaligned += 1;
                    if let Some(e) = one(cpu, work, &mut left) {
                        return Some(e);
                    }
                    continue;
                }
                work.faults += 1;
                cpu.stats.exceptions += 1;
                let present = u64::from(is_permission_fault(dfsc));
                let write = u64::from(iss & ISS_WNR != 0);
                // A user-mode page fault's error code (P, W/R, U/S).
                let error = present | write << 1 | 4;
                return Some(Exit::Exception {
                    vector: x64emu::cpu::PF,
                    error,
                    cr2: Some(frame.fault_address()),
                });
            }
            EC_INSTRUCTION_ABORT_LOWER => {
                return Some(broken(cpu, &frame, rip, "an instruction abort"));
            }
            _ => return Some(broken(cpu, &frame, rip, "an exception it has no use for")),
        }
    }
    Some(Exit::Budget)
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
