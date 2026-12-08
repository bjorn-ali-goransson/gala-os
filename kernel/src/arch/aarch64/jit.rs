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
/// Writes to a page's code (each dropping its translations) after which
/// the page is left to the interpreter: a page a program keeps writing
/// and running (data beside code, a JIT's patched stubs) would otherwise
/// be translated and dropped at every write. A named limit: such a page
/// stays interpreted until its mapping changes.
const HOT_WRITES: u32 = 8;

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
    /// The guest bytes it was translated from: `[rip, rip + len)`.
    len: u32,
    /// Its first word, from `BASE`.
    host: u32,
    words: u32,
    insns: u32,
    points: Vec<Point>,
    state: State,
}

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
}

/// What the cache did since a thread last took it into its `JitWork`
/// (invalidations happen in whatever thread changes the memory).
#[derive(Clone, Copy, Debug, Default)]
struct Pending {
    by_write: u64,
    by_mapping: u64,
    by_flush: u64,
    by_full: u64,
    hot: u64,
    reused: u64,
}

/// A space's translated code (`UserSpace::jit`).
pub struct Cache {
    /// The code pages, mapped from `BASE` in order (owned here: their
    /// leaves are borrowed, so the space's teardown leaves them).
    pages: Vec<Frame>,
    /// Words used from `BASE` (past them nothing was ever placed).
    used: usize,
    /// The words before `start` reserved (the probe's), never freed.
    start: usize,
    /// Blocks by slot (`State`); a free slot is reused.
    blocks: Vec<Rec>,
    free_slots: Vec<u32>,
    /// (rip, slot) of the live blocks and the interpreter's rips, by rip.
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
    pending: Pending,
    scratch: Vec<u32>,
    scratch_points: Vec<Point>,
}

/// Where a thread goes on at a rip.
pub(in crate::arch) enum Found {
    /// Translated: the thread is counted inside translated code (in
    /// epoch parity `parity`) until it calls `Cache::left`.
    Block {
        va: u64,
        index: u32,
        parity: u8,
    },
    Interpret,
}

/// What `Cache::left` tells of the block a thread left.
pub(in crate::arch) struct Left {
    pub rip: u64,
    pub insns: u32,
    /// The guest instruction a host pc was in: its rip, its point, the
    /// instructions of the block before it.
    pub at: Option<(u64, Point, u32)>,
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

fn page_of(va: u64) -> u64 {
    va & !(PAGE_SIZE - 1)
}

impl Cache {
    pub const fn new() -> Self {
        Cache {
            pages: Vec::new(),
            used: 0,
            start: 0,
            blocks: Vec::new(),
            free_slots: Vec::new(),
            by_rip: Vec::new(),
            by_host: Vec::new(),
            holes: Vec::new(),
            retired: 0,
            epoch: 0,
            inside: [0; 2],
            hot: Vec::new(),
            pending: Pending {
                by_write: 0,
                by_mapping: 0,
                by_flush: 0,
                by_full: 0,
                hot: 0,
                reused: 0,
            },
            scratch: Vec::new(),
            scratch_points: Vec::new(),
        }
    }

    /// The block at `rip`, translated now if it is not yet (`guard`
    /// write-protects a page of its code first: `Mapper::guard_code_4k`
    /// and the TLB flush, which the caller owns).
    pub(in crate::arch) fn find(
        &mut self,
        mapper: &mut UserMapper,
        rip: u64,
        work: &mut JitWork,
        guard: &mut dyn FnMut(&mut UserMapper, u64),
    ) -> Found {
        self.take_pending(work);
        if self.is_hot(page_of(rip)) {
            return Found::Interpret;
        }
        let index = match self.by_rip.binary_search_by_key(&rip, |e| e.0) {
            Ok(i) => self.by_rip[i].1,
            Err(_) => match self.translate(mapper, rip, work, guard) {
                Some(index) => index,
                None => return Found::Interpret,
            },
        };
        if index == INTERPRETED {
            return Found::Interpret;
        }
        let parity = (self.epoch & 1) as u8;
        self.inside[usize::from(parity)] += 1;
        let b = &self.blocks[index as usize];
        Found::Block { va: BASE + u64::from(b.host) * 4, index, parity }
    }

    /// The thread that entered block `index` (`find`'s `parity`) is out
    /// of translated code: what it left, `pc` mapped back to a guest
    /// instruction if it is inside the block.
    pub(in crate::arch) fn left(&mut self, index: u32, parity: u8, pc: Option<u64>) -> Left {
        let slot = &mut self.inside[usize::from(parity)];
        *slot = slot.saturating_sub(1);
        // The block's record lives on until this thread is counted out.
        let left = match self.blocks.get(index as usize) {
            Some(b) => {
                Left { rip: b.rip, insns: b.insns, at: pc.and_then(|pc| self.locate(index, pc)) }
            }
            None => Left { rip: 0, insns: 0, at: None },
        };
        self.reclaim();
        left
    }

    /// Adds what the cache did meanwhile to `work`.
    fn take_pending(&mut self, work: &mut JitWork) {
        let p = core::mem::take(&mut self.pending);
        work.by_write += p.by_write;
        work.by_mapping += p.by_mapping;
        work.by_flush += p.by_flush;
        work.by_full += p.by_full;
        work.hot += p.hot;
        work.reused += p.reused;
    }

    fn is_hot(&self, page: u64) -> bool {
        !self.hot.is_empty()
            && self
                .hot
                .binary_search_by_key(&page, |e| e.0)
                .is_ok_and(|i| self.hot[i].1 >= HOT_WRITES)
    }

    /// Translates the block at `rip` into the cache: its index, or None
    /// (the interpreter runs the instruction).
    fn translate(
        &mut self,
        mapper: &mut UserMapper,
        rip: u64,
        work: &mut JitWork,
        guard: &mut dyn FnMut(&mut UserMapper, u64),
    ) -> Option<u32> {
        if !self.scratch_ready() {
            work.no_room += 1;
            return None;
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
            &mut Fetch { mapper },
            rip,
            &mut self.scratch,
            &mut self.scratch_points,
            options(),
        ) {
            Ok(b) => b,
            Err(Refused::Interpret(stop)) => {
                ledger_row(&stop, rip);
                // Remembered: the interpreter runs it from now on (until
                // its page changes).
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
        let mut points = Vec::new();
        if points.try_reserve_exact(insns).is_err()
            || self.blocks.try_reserve(1).is_err()
            || self.by_rip.try_reserve(1).is_err()
            || self.by_host.try_reserve(1).is_err()
        {
            work.no_room += 1;
            return None;
        }
        let start = match self.place(mapper, block.words) {
            Some(s) => s,
            None => {
                // Full: everything dropped; its words come back once no
                // thread can be running them (later translations).
                self.drop_all(Why::Full);
                work.no_room += 1;
                return None;
            }
        };
        let _ = points.try_extend_from_slice(&self.scratch_points[..insns]);
        let rec = Rec {
            rip,
            len: block.guest_len,
            host: start as u32,
            words: block.words as u32,
            insns: block.insns,
            points,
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
        let at = self.by_rip.partition_point(|e| e.0 < rip);
        let _ = self.by_rip.try_insert(at, (rip, index));
        let at = self.by_host.partition_point(|e| e.0 < start as u32);
        let _ = self.by_host.try_insert(at, (start as u32, index));
        work.blocks += 1;
        work.translated += u64::from(block.insns);
        work.words += block.words as u64;
        Some(index)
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

    // ---- invalidation ----------------------------------------------------

    /// Drops the blocks made from guest bytes in `[lo, hi)` (and the
    /// interpreter's rips there): they are found no more, their code is
    /// retired. Whether any was.
    fn drop_range(&mut self, lo: u64, hi: u64, why: Why) -> bool {
        // A block's instructions start on one page, its last may end 14
        // bytes into the next: blocks overlapping `lo` start after this.
        let from = lo.saturating_sub(PAGE_SIZE + 16);
        let first = self.by_rip.partition_point(|e| e.0 < from);
        let overlaps = |rip: u64, slot: u32, blocks: &[Rec]| {
            if slot == INTERPRETED {
                return (lo..hi).contains(&rip);
            }
            let end = rip + u64::from(blocks[slot as usize].len.max(1));
            rip < hi && end > lo
        };
        let any = self.by_rip[first..]
            .iter()
            .take_while(|e| e.0 < hi)
            .any(|&(rip, slot)| overlaps(rip, slot, &self.blocks));
        if !any {
            return false;
        }
        let (blocks, epoch) = (&mut self.blocks, self.epoch);
        let mut dropped = 0u64;
        self.by_rip.retain(|&(rip, slot)| {
            if rip < from || rip >= hi || !overlaps(rip, slot, blocks) {
                return true;
            }
            if slot != INTERPRETED {
                blocks[slot as usize].state = State::Retired(epoch);
                dropped += 1;
            }
            false
        });
        self.retired += dropped as u32;
        let p = &mut self.pending;
        *match why {
            Why::Written => &mut p.by_write,
            Why::Mapping => &mut p.by_mapping,
            Why::Flush => &mut p.by_flush,
            Why::Full => &mut p.by_full,
        } += dropped;
        self.reclaim();
        dropped != 0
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
    /// NEXT: where it starts (`probe`). Its words are never reused.
    pub(in crate::arch) fn place_probe(&mut self, mapper: &mut UserMapper) -> Option<u64> {
        use ::x64jit::a64::{W, add_imm, movz, svc};
        if !self.scratch_ready() || !self.blocks.is_empty() {
            return None;
        }
        let words = [
            add_imm(W::X64, regs::gpr(0), regs::gpr(0), 1),
            movz(W::X64, regs::RIP, PROBE_RIP as u32, 0),
            svc(exit::NEXT),
        ];
        self.scratch[..words.len()].copy_from_slice(&words);
        let start = self.place(mapper, words.len())?;
        self.start = self.used;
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
        let word = u32::try_from(pc.checked_sub(BASE)? / 4).ok()?;
        let i = self.by_host.partition_point(|e| e.0 <= word).checked_sub(1)?;
        self.locate(self.by_host[i].1, pc).map(|(rip, _, _)| rip)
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
        let Found::Block { va, index, parity } = found else {
            if let Some(e) = one(cpu, work, &mut left) {
                return Some(e);
            }
            continue;
        };
        let mut frame = enter_frame(cpu, va);
        super::x64::running_block(cpu.rip);
        call(&mut frame);
        work.entries += 1;
        let ec = u64::from(frame.vector());
        let pc = frame.ip();
        // Out of translated code: the block's record stays valid for this
        // look (the thread was counted inside until now).
        let out = space.lock().jit_left(index, parity, (ec == EC_DATA_ABORT_LOWER).then_some(pc));
        let (rip, insns) = (out.rip, out.insns);
        let w = frame.user_regs().to_words();
        match ec {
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
                let Some((at, point, before)) = out.at else {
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
                let write = iss & ISS_WNR != 0;
                let far = frame.fault_address();
                // A write to code the JIT holds translations of: they are
                // dropped and the page writable again (`jit_wp`); the
                // interpreter makes the store (the block it was in may be
                // the one dropped).
                let guarded = dfsc == DFSC_ALIGNMENT
                    || (write && is_permission_fault(dfsc) && space.lock().unguard_code(far));
                if guarded {
                    if dfsc == DFSC_ALIGNMENT {
                        // An unaligned ordered access: the interpreter's.
                        work.unaligned += 1;
                    }
                    if let Some(e) = one(cpu, work, &mut left) {
                        return Some(e);
                    }
                    continue;
                }
                work.faults += 1;
                cpu.stats.exceptions += 1;
                let present = u64::from(is_permission_fault(dfsc));
                // A user-mode page fault's error code (P, W/R, U/S).
                let error = present | u64::from(write) << 1 | 4;
                return Some(Exit::Exception { vector: x64emu::cpu::PF, error, cr2: Some(far) });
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
