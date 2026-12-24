//! Translated x86-64 code on the web platform (ROADMAP WA milestone 6;
//! kernel/x64wasm): the web counterpart of the ARM64 kernel's x64 JIT
//! (arch/aarch64/jit.rs). A program thread's hot regions are translated
//! to WebAssembly modules (`x64wasm::translate`), which the thread's
//! Worker compiles and instantiates on the kernel's own shared memory
//! (wasm/js/x64wasm.mjs) and puts in its function table; the kernel then
//! calls a module's `run` through that table. The interpreter runs the
//! rest (`arch::x64_interp`): a region's first visits, the instructions a
//! block leaves to it (an INTERP exit), the memory a block's TLB does not
//! cover (a MEM exit), code under the trap flag.
//!
//! `x64wasm=<off|on|diff>` (on by default): off, the interpreter alone;
//! on; diff, one block at a time, each run first by the interpreter on a
//! shadow (nothing written, its stores logged) and compared.
//!
//! Who holds what (ARCHITECTURE "The translator to WebAssembly", caches):
//! - the process (its space, `SoftSpace::jit`): `Cache`, its modules'
//!   bytes, which rip is which module's block, its pages' heat, which
//!   pages are guarded for their code;
//! - the Worker (wasm/js/x64wasm.mjs): module id -> its compiled
//!   instance's slot in the Worker's function table (one kernel instance
//!   per Worker, so one table per Worker);
//! - the thread (`THREAD`): its context block and TLB in linear memory,
//!   the generation its TLB is of, the slots it knows, keyed by the Worker
//!   it learnt them on (with Workers as CPUs a thread that moves to
//!   another processor's Worker drops them: `Thread::on`);
//! - with Workers as CPUs, the processor's Worker: how much of the list
//!   of dropped modules it was told (`DEAD_SEEN`), whichever of its
//!   threads told it.
//!
//! The code's state is precise at every exit (x64wasm's invariant: a
//! block's memory probes come before any change to registers or flags),
//! so every exit hands the interpreter the guest state as of an
//! instruction boundary, and the interpreter raises any fault.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::Mutex;

use crate::mm::heap::TryVec;

use x64emu::{Cpu, Exit};
use x64wasm::ctx::{self, Ctx};
use x64wasm::shoot::{self, Mark};
use x64wasm::translate::{self, Code, Options, Refused};

use crate::arch::x64_interp::{GuestSpace, Interpret, JitWork, StoreLog, insn_key};

use crate::arch::soft_space::{Mirror, SoftSpace, SpaceLock};

const OFF: u8 = 0;
const ON: u8 = 1;
const DIFF: u8 = 2;

static MODE: AtomicU8 = AtomicU8::new(ON);

/// `x64wasm=<on|off|diff>` from the command line (`None`: not given, the
/// default); the mode the boot runs with is logged either way.
pub fn set_mode(text: Option<&str>) {
    let mode = match text {
        Some("on") => ON,
        Some("off") => OFF,
        Some("diff") => DIFF,
        Some(other) => {
            crate::warn!("x64wasm: unknown mode {other:?} (on, off, diff); the default stays");
            MODE.load(Ordering::Relaxed)
        }
        None => MODE.load(Ordering::Relaxed),
    };
    MODE.store(mode, Ordering::Relaxed);
    let name = match mode {
        OFF => "off",
        DIFF => "diff",
        _ => "on",
    };
    let given = if matches!(text, Some("on" | "off" | "diff")) { "" } else { " (the default)" };
    crate::info!("x64wasm: {name}{given}");
}

/// Translated code's memory accesses ordered by the code itself
/// (`Options::ordered`: x86's ordering on a weakly-ordered host), from
/// `x64wasm_order=<plain|atomic>`.
static ORDERED: AtomicU8 = AtomicU8::new(0);

/// `x64wasm_order=<plain|atomic>` from the command line (`None`: the
/// default, plain); logged either way.
pub fn set_order(text: Option<&str>) {
    let ordered = match text {
        Some("atomic") => true,
        Some("plain") | None => false,
        Some(other) => {
            crate::warn!("x64wasm: unknown order {other:?} (plain, atomic); plain");
            false
        }
    };
    ORDERED.store(u8::from(ordered), Ordering::Relaxed);
    crate::info!(
        "x64wasm: memory accesses {}{}",
        if ordered { "atomic (ordered by the code)" } else { "plain (ordered by the host)" },
        if text.is_some() { "" } else { " (the default)" }
    );
}

/// Where modules compile with Workers as CPUs: off the thread (a compile
/// Worker per processor's Worker, the default) or on it
/// (`x64wasm_compile=thread`, as the fallback always does).
static OFF_THREAD: AtomicU8 = AtomicU8::new(1);

/// `x64wasm_compile=<worker|thread>` from the command line (`None`: the
/// default, worker); logged either way.
pub fn set_compile(text: Option<&str>) {
    let off = match text {
        Some("worker") | None => true,
        Some("thread") => false,
        Some(other) => {
            crate::warn!("x64wasm: unknown compile {other:?} (worker, thread); worker");
            true
        }
    };
    OFF_THREAD.store(u8::from(off), Ordering::Relaxed);
    crate::info!(
        "x64wasm: modules compile {}{}",
        if off {
            "off the thread, in a compile Worker, with Workers as CPUs (on it with one Worker \
             per thread)"
        } else {
            "on the thread"
        },
        if text.is_some() { "" } else { " (the default)" }
    );
}

/// `x64wasm_blocks=on`: the translated code marks the blocks that run
/// (`Options::blocks_run`), and the report says how many of those
/// translated ran (a measurement: four instructions per block entered).
static BLOCKS_RUN: AtomicU8 = AtomicU8::new(0);

/// `x64wasm_blocks=<on|off>` from the command line (`None`: off).
pub fn set_blocks(text: Option<&str>) {
    let on = match text {
        Some("on") => true,
        Some("off") | None => false,
        Some(other) => {
            crate::warn!("x64wasm: unknown blocks {other:?} (on, off); off");
            false
        }
    };
    BLOCKS_RUN.store(u8::from(on), Ordering::Relaxed);
    if on {
        crate::info!("x64wasm: x64wasm_blocks=on: the blocks that run are counted");
    }
}

fn counting_blocks() -> bool {
    BLOCKS_RUN.load(Ordering::Relaxed) != 0
}

fn enabled() -> bool {
    MODE.load(Ordering::Relaxed) != OFF
}

fn diffing() -> bool {
    MODE.load(Ordering::Relaxed) == DIFF
}

/// Visits of a branch target, in the interpreter, before its region is
/// translated: a region run once (start-up code, a loader's) stays
/// interpreted, which costs less than compiling it.
const HOT: u32 = 16;
/// Writes to a page's code (each dropping its modules) after which the
/// page is left to the interpreter: as the ARM64 JIT's `HOT_WRITES`, a
/// named limit; such a page stays interpreted until its mapping changes.
const HOT_WRITES: u32 = 8;
/// The most module bytes a process keeps (all dropped, `by_full`, past
/// it): each Worker that runs a module compiles its own copy.
const MAX_BYTES: usize = 32 << 20;
/// Instructions a block may retire past the budget given (a block takes
/// its instructions at its exit, at most `max_insns`).
const MAX_INSNS: u32 = 64;

fn options() -> Options {
    Options {
        max_insns: MAX_INSNS,
        ordered: ORDERED.load(Ordering::Relaxed) != 0,
        blocks_run: counting_blocks(),
        ..Options::default()
    }
}

/// Module ids: global, never reused (a Worker's table maps them to its
/// slots, whichever process's they are).
static NEXT_ID: AtomicU32 = AtomicU32::new(1);

/// Ids of dropped modules, in order: each thread hands those it has not
/// seen to its Worker to free (`THREAD.dead_seen`). A limit: 4 bytes per
/// module ever dropped, for the page's life.
static DEAD: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// With Workers as CPUs, how much of `DEAD` each processor's Worker was
/// handed (by any thread it runs; `Thread::sweep`).
static DEAD_SEEN: [core::sync::atomic::AtomicUsize; crate::sched::cpus::MAX] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; crate::sched::cpus::MAX];

/// Per processor (Workers as CPUs), its Worker's arrivals from its
/// compile Worker (wasm/js/x64wasm.mjs): `[ARRIVING, TAKEN]`, modules
/// posted back and not yet taken (the compile Worker adds one after its
/// post, the Worker takes one away when it took the module: briefly below
/// 0 when the Worker was first), and modules taken, which tells a
/// thread waiting for one to ask again. Read by the thread without a
/// call: a thread whose compile arrived lets its Worker take it
/// (`Thread::receive`).
static ARRIVALS: [[AtomicU32; 2]; crate::sched::cpus::MAX] =
    [const { [AtomicU32::new(0), AtomicU32::new(0)] }; crate::sched::cpus::MAX];
const ARRIVING: usize = 0;
const TAKEN: usize = 1;

/// Every thread's mark (`x64wasm::shoot`): whether it is inside
/// translated code, and of which space. A mark is never freed
/// (`shootdown` reads the list without the threads): an ended thread's
/// goes to `SPARE_MARKS` for the next thread to take, so the list is as
/// long as the most threads that ran translated code at once.
static MARKS: Mutex<Vec<&'static Mark>> = Mutex::new(Vec::new());

/// Marks of ended threads (outside translated code for good), listed in
/// `MARKS` already, for new threads (`Thread::new`, `thread_ended`).
static SPARE_MARKS: Mutex<Vec<&'static Mark>> = Mutex::new(Vec::new());

/// The space whose generation word is at `gen_word` changed a mapping
/// (`SoftSpace::changed`, under its lock, the generation moved): waits
/// until no thread is still inside a block it entered before (each
/// leaves at its next block's entry). A page guarded for its code is
/// then written by no stale TLB entry, a frame unmapped is no longer
/// reached through one. The interpreter keeps its window of one
/// instruction (its TLB is checked at each access).
pub fn shootdown(gen_word: usize) {
    let marks = MARKS.lock().unwrap_or_else(|e| e.into_inner());
    shoot::wait_out(gen_word, marks.iter().copied(), |k| {
        crate::warn!(
            "x64wasm: shootdown: thread mark {k} still inside translated code after {} spins \
             (a block that does not reach its next entry?); waiting on",
            shoot::SLOW
        );
    });
}

fn page_of(va: u64) -> u64 {
    va & !(ctx::PAGE - 1)
}

/// A module of a process.
struct Mod {
    bytes: Vec<u8>,
    /// Its blocks' rips, guest instruction counts and guest byte lengths
    /// (its block index is the position).
    blocks: Vec<(u64, u32, u32)>,
    first_page: u64,
    last_page: u64,
    /// With `x64wasm_blocks=on`: its blocks seen running (bit j).
    ran: u64,
}

/// What a rip is to the dispatcher.
enum Found {
    /// Module `id`'s block `index`, of `insns` instructions.
    Block { id: u32, index: u32, insns: u32, bytes: Option<Vec<u8>> },
    /// The interpreter's (cold, its first instruction refused, its page
    /// written too often): `key` the refused instruction's, or 0.
    Interpret(u32),
}

/// What the cache did since a thread last took it into its `JitWork`.
#[derive(Clone, Copy, Debug, Default)]
struct Pending {
    by_write: u64,
    by_mapping: u64,
    by_flush: u64,
    by_full: u64,
    hot: u64,
}

/// A process's translations (the space's `jit` field).
#[derive(Default)]
pub struct Cache {
    modules: BTreeMap<u32, Mod>,
    /// Block rip -> (module id, block index).
    blocks: BTreeMap<u64, (u32, u32)>,
    /// Guarded page -> the modules translated from it.
    by_page: BTreeMap<u64, Vec<u32>>,
    /// Branch target -> visits in the interpreter.
    heat: BTreeMap<u64, u32>,
    /// Rips whose first instruction the translator refused -> its
    /// `insn_key` (not tried again until the page changes).
    refused: BTreeMap<u64, u32>,
    /// Rips of instructions blocks leave to the interpreter -> their
    /// `insn_key` (`JitWork::top`).
    stops: BTreeMap<u64, u32>,
    /// Page -> writes to its code: at `HOT_WRITES`, left interpreted.
    written: BTreeMap<u64, u32>,
    bytes: usize,
    pending: Pending,
}

/// The guest's code, read under the space's lock (a fetch stops at a
/// page the program may not execute), each fetch kept (`seen`) so that
/// the bytes can be read again once their pages are guarded
/// (`Cache::find`).
struct Fetch<'a, M: Mirror> {
    space: &'a mut SoftSpace<M>,
    seen: Vec<(u64, [u8; 15], u8)>,
    /// A fetch could not be kept (no memory): the module is not used.
    lost: bool,
}

impl<M: Mirror> Fetch<'_, M> {
    /// Whether every byte the translator read still holds what it read.
    fn unchanged(&mut self) -> bool {
        self.seen.iter().all(|&(rip, bytes, n)| {
            let mut now = [0u8; 15];
            let n = usize::from(n);
            self.space.read(rip, &mut now[..n]).is_ok() && now[..n] == bytes[..n]
        })
    }
}

impl<M: Mirror> Code for Fetch<'_, M> {
    fn fetch(&mut self, rip: u64, buf: &mut [u8; 15]) -> usize {
        let n = self.read(rip, buf);
        if self.seen.try_push((rip, *buf, n as u8)).is_err() {
            self.lost = true;
        }
        n
    }
}

impl<M: Mirror> Fetch<'_, M> {
    fn read(&mut self, rip: u64, buf: &mut [u8; 15]) -> usize {
        let mut n = 0;
        while n < buf.len() {
            let va = rip.wrapping_add(n as u64);
            let executable =
                self.space.host_page(page_of(va)).is_some_and(|(_, f)| f.user && f.executable);
            if !executable {
                break;
            }
            // The rest of this page, at most.
            let room = ((ctx::PAGE - (va & (ctx::PAGE - 1))) as usize).min(buf.len() - n);
            if self.space.read(va, &mut buf[n..n + room]).is_err() {
                break;
            }
            n += room;
        }
        n
    }
}

impl Cache {
    /// The block at `rip`, translating its region when it is hot enough
    /// (`branched`: rip was reached by a branch, which is where regions
    /// start). Called with the space locked: `space` is the space this
    /// cache is in, borrowed apart from it.
    fn find<M: Mirror>(
        space: &mut SoftSpace<M>,
        rip: u64,
        branched: bool,
        work: &mut JitWork,
    ) -> Found {
        if let Some(&(id, index)) = space.jit.blocks.get(&rip) {
            return space.jit.found(id, index, false);
        }
        if let Some(&key) = space.jit.refused.get(&rip) {
            return Found::Interpret(key);
        }
        if !branched || space.jit.written.get(&page_of(rip)).is_some_and(|&n| n >= HOT_WRITES) {
            return Found::Interpret(0);
        }
        // Its page is not there (yet): the interpreter faults it in;
        // nothing to translate, nothing to count.
        if space.host_page(page_of(rip)).is_none() {
            return Found::Interpret(0);
        }
        let heat = space.jit.heat.entry(rip).or_insert(0);
        *heat += 1;
        if *heat < HOT {
            return Found::Interpret(0);
        }
        space.jit.heat.remove(&rip);
        let mut fetch = Fetch { space, seen: Vec::new(), lost: false };
        let made = translate::translate(&mut fetch, rip, options());
        let Fetch { seen, lost, .. } = fetch;
        let m = match made {
            Ok(m) => m,
            Err(Refused::Interpret(stop)) => {
                let key = insn_key(&stop.bytes, stop.len);
                // Its page's change (`drop_page`) lets it be tried again.
                let _ = space.jit.refused.insert(rip, key);
                ledger_row(&stop, rip);
                return Found::Interpret(key);
            }
            Err(Refused::Oom) => {
                work.no_room += 1;
                return Found::Interpret(0);
            }
        };
        if space.jit.bytes + m.bytes.len() > MAX_BYTES {
            space.jit.pending.by_full += space.jit.modules.len() as u64;
            space.jit.drop_all();
        }
        if lost {
            work.no_room += 1;
            return Found::Interpret(0);
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let mut blocks = Vec::new();
        if blocks.try_reserve_exact(m.blocks.len()).is_err() {
            work.no_room += 1;
            return Found::Interpret(0);
        }
        for b in &m.blocks {
            // Within the room reserved above.
            let _ = blocks.try_push((b.rip, b.insns, b.guest_len));
        }
        space.jit.bytes += m.bytes.len();
        space.jit.modules.insert(
            id,
            Mod {
                bytes: m.bytes,
                blocks,
                first_page: m.first_page,
                last_page: m.last_page,
                ran: 0,
            },
        );
        // Its code pages: guarded (read-only to the program, so a write
        // to them reaches `page_written`), the other threads' TLBs
        // dropped (`SoftSpace::guard_code` moves the generation). A page
        // the module cannot be listed under would not drop it when
        // written: then the module goes at once.
        let mut page = m.first_page;
        while page <= m.last_page {
            space.guard_code(page);
            if space.jit.by_page.entry(page).or_default().try_push(id).is_err() {
                space.jit.drop_module(id);
                work.no_room += 1;
                return Found::Interpret(0);
            }
            page += ctx::PAGE;
        }
        // Another thread may have written the code between the fetches
        // and the guard (its store needed no lock): read again, now that
        // any later write must take the space's lock this holds and
        // finds the page guarded. Changed: the module is stale already.
        if !(Fetch { space: &mut *space, seen, lost: false }).unchanged() {
            space.jit.drop_module(id);
            work.by_write += 1;
            work.changed_while_made += 1;
            return Found::Interpret(0);
        }
        for (k, b) in m.blocks.iter().enumerate() {
            // A rip already another module's block stays that one's.
            space.jit.blocks.entry(b.rip).or_insert((id, k as u32));
            if let Some(stop) = &b.stop {
                let at = b.rip + u64::from(b.guest_len);
                space.jit.stops.insert(at, insn_key(&stop.bytes, stop.len));
                ledger_row(stop, at);
            }
            work.blocks += 1;
            work.translated += u64::from(b.insns);
        }
        work.modules += 1;
        work.words += space.jit.modules.get(&id).map_or(0, |m| m.bytes.len() as u64);
        match m.blocks.iter().position(|b| b.rip == rip) {
            Some(index) => space.jit.found(id, index as u32, true),
            None => Found::Interpret(0),
        }
    }

    /// Block `index` of module `id`, with the module's bytes when the
    /// caller's Worker may not have them (`fresh`, or asked for).
    fn found(&self, id: u32, index: u32, fresh: bool) -> Found {
        let Some(m) = self.modules.get(&id) else { return Found::Interpret(0) };
        let insns = m.blocks.get(index as usize).map_or(0, |b| b.1);
        let bytes = if fresh { copy(&m.bytes) } else { None };
        Found::Block { id, index, insns, bytes }
    }

    /// The guest bytes block `index` of module `id` was made from (0: no
    /// such block).
    fn guest_len(&self, id: u32, index: u32) -> usize {
        self.modules.get(&id).and_then(|m| m.blocks.get(index as usize)).map_or(0, |b| b.2 as usize)
    }

    /// The bytes of module `id`, for a Worker that has not compiled it.
    fn bytes_of(&self, id: u32) -> Option<Vec<u8>> {
        self.modules.get(&id).and_then(|m| copy(&m.bytes))
    }

    /// `x64wasm_blocks=on`: module `id`'s blocks in `bits` ran; how many
    /// of them for the first time.
    fn ran(&mut self, id: u32, bits: u64) -> u64 {
        let Some(m) = self.modules.get_mut(&id) else { return 0 };
        let new = bits & !m.ran;
        m.ran |= bits;
        u64::from(new.count_ones())
    }

    /// The program (or the kernel for it) wrote to guarded page `page`:
    /// its modules dropped (`SoftSpace::unguard_code`).
    pub fn page_written(&mut self, page: u64) {
        let n = self.written.entry(page).or_insert(0);
        *n += 1;
        if *n == HOT_WRITES {
            self.pending.hot += 1;
        }
        self.pending.by_write += self.drop_page(page);
    }

    /// `page`'s mapping changed (unmapped, replaced, protected, moved).
    pub fn page_changed(&mut self, page: u64) {
        self.written.remove(&page);
        self.pending.by_mapping += self.drop_page(page);
    }

    /// `page` is mapped where nothing was (demand paging): region entries
    /// refused for want of its bytes (on it, or an instruction it cut
    /// off: x64wasm's `fetchable`) may be tried again.
    pub fn page_mapped(&mut self, page: u64) {
        let span = page.saturating_sub(14)..page.saturating_add(ctx::PAGE);
        while let Some((&rip, _)) = self.refused.range(span.clone()).next() {
            self.refused.remove(&rip);
        }
    }

    /// NtFlushInstructionCache of `[base, base + len)`.
    pub fn flush(&mut self, base: u64, len: u64) {
        let mut page = page_of(base);
        while page < base.saturating_add(len) {
            self.pending.by_flush += self.drop_page(page);
            page += ctx::PAGE;
        }
    }

    /// Drops the modules made from `page`: how many.
    fn drop_page(&mut self, page: u64) -> u64 {
        self.refused.retain(|&rip, _| page_of(rip) != page);
        self.stops.retain(|&rip, _| page_of(rip) != page);
        let Some(ids) = self.by_page.remove(&page) else { return 0 };
        let mut n = 0;
        for id in ids {
            n += u64::from(self.drop_module(id));
        }
        n
    }

    fn drop_module(&mut self, id: u32) -> bool {
        let Some(m) = self.modules.remove(&id) else { return false };
        for &(rip, _, _) in &m.blocks {
            if self.blocks.get(&rip).is_some_and(|&(owner, _)| owner == id) {
                self.blocks.remove(&rip);
            }
        }
        let mut page = m.first_page;
        while page <= m.last_page {
            if let Some(ids) = self.by_page.get_mut(&page) {
                ids.retain(|&other| other != id);
            }
            page += ctx::PAGE;
        }
        self.bytes -= m.bytes.len();
        // No room in the list: the Workers keep the module's slot (a
        // table slot lost, never a stale call: the id is never bound
        // again).
        if DEAD.lock().unwrap_or_else(|e| e.into_inner()).try_push(id).is_err() {
            crate::warn!("x64wasm: no memory to list module {id} as dropped: its slots stay used");
        }
        true
    }

    fn drop_all(&mut self) {
        while let Some(id) = self.modules.keys().next().copied() {
            self.drop_module(id);
        }
    }

    /// What the cache did since the last call, into `work`.
    fn take_pending(&mut self, work: &mut JitWork) {
        let p = core::mem::take(&mut self.pending);
        work.by_write += p.by_write;
        work.by_mapping += p.by_mapping;
        work.by_flush += p.by_flush;
        work.by_full += p.by_full;
        work.hot += p.hot;
    }
}

impl Drop for Cache {
    /// The process's modules die with it: every Worker frees their slots.
    fn drop(&mut self) {
        self.drop_all();
    }
}

fn copy(bytes: &[u8]) -> Option<Vec<u8>> {
    crate::mm::heap::try_to_vec(bytes).ok()
}

/// A ledger row for an instruction translated code leaves to the
/// interpreter (`x64wasm 0f a2 interpreted`).
fn ledger_row(stop: &translate::Stop, rip: u64) {
    let mut name = [0u8; 40];
    let n = crate::arch::x64_interp::insn_name("x64wasm", &stop.bytes, stop.len, &mut name);
    crate::nt::ledger::record_user(&name[..n], "interpreted", rip);
}

// ---- the thread's side ---------------------------------------------------

/// A thread's context block and TLB (linear memory the modules read and
/// write: their addresses are what `run` is given) and what it knows.
struct Thread {
    ctx: alloc::boxed::Box<Ctx>,
    tlb: alloc::boxed::Box<[u8; ctx::TLB_BYTES]>,
    /// The space generation its TLB is of.
    generation: u64,
    /// Module id -> its slot in this Worker's function table.
    slots: BTreeMap<u32, u32>,
    /// The Worker `slots` are of (Workers as CPUs: its processor; NONE:
    /// one Worker per thread, the thread's own).
    on: u32,
    /// How much of `DEAD` it has handed to its Worker (one Worker per
    /// thread) or taken out of `slots` (Workers as CPUs: the Worker's own
    /// count is `DEAD_SEEN`).
    dead_seen: usize,
    /// Its mark in `MARKS`: inside translated code or not.
    mark: &'static Mark,
    /// Modules its Worker compiles off the thread for it (Workers as
    /// CPUs) -> the Worker's count of arrivals taken (`ARRIVALS`'
    /// `TAKEN`) when it last asked (it asks again once that moved), and
    /// when it first asked.
    pending: BTreeMap<u32, (u32, u64)>,
}

std::thread_local! {
    static THREAD: RefCell<Option<Thread>> = const { RefCell::new(None) };
    /// Whether a compile of the thread's is in flight (its `pending` not
    /// empty), for `one`'s count of instructions interpreted meanwhile.
    static COMPILING: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// The calling thread ends (`threads::exit`, on its own stack): its
/// context block, TLB and module lists are freed (its storage is freed
/// after it, which runs no destructor) and its mark is left for the next
/// thread. None of it is reached again: the thread runs no more
/// translated code, and the module and its Workers hold no pointer to
/// its context block between calls.
pub fn thread_ended() {
    let taken = THREAD.with(|t| t.try_borrow_mut().map(|mut t| t.take()));
    let t = match taken {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(_) => {
            // Ended from inside `run` (it holds the state): kept for good.
            crate::warn!(
                "x64wasm: thread {} ended inside translated code's run: its context block and \
                 TLB are kept for good",
                super::threads::current().as_usize()
            );
            return;
        }
    };
    let mut spare = SPARE_MARKS.lock().unwrap_or_else(|e| e.into_inner());
    // No room to keep it spare: it stays listed, 8 bytes, outside
    // translated code for good.
    let _ = spare.try_push(t.mark);
}

/// `Thread::on` with one Worker per thread.
const NOT_MULTIPLEXED: u32 = u32::MAX;

impl Thread {
    fn new() -> Option<Thread> {
        let ctx = crate::mm::heap::try_box(Ctx::default()).ok()?;
        let tlb = crate::mm::heap::try_box([0u8; ctx::TLB_BYTES]).ok()?;
        // Listed before it runs any: a thread `shootdown` cannot see
        // runs no translated code. An ended thread's mark first (listed).
        let spare = SPARE_MARKS.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let mark: &'static Mark = match spare {
            Some(mark) => mark,
            None => {
                let mark: &'static Mark =
                    alloc::boxed::Box::leak(crate::mm::heap::try_box(Mark::new()).ok()?);
                let mut marks = MARKS.lock().unwrap_or_else(|e| e.into_inner());
                marks.try_push(mark).ok()?;
                mark
            }
        };
        let mut t = Thread {
            ctx,
            tlb,
            generation: u64::MAX,
            slots: BTreeMap::new(),
            on: NOT_MULTIPLEXED,
            dead_seen: 0,
            mark,
            pending: BTreeMap::new(),
        };
        t.clear_tlb();
        Some(t)
    }

    fn clear_tlb(&mut self) {
        let empty = ctx::tlb_empty();
        for e in self.tlb.chunks_exact_mut(ctx::TLB_ENTRY as usize) {
            e.copy_from_slice(&empty);
        }
    }

    /// The TLB as of the space's generation now.
    fn sync<M: Mirror>(&mut self, space: &SpaceLock<M>) {
        let g = GuestSpace::generation(space);
        if g != self.generation {
            self.clear_tlb();
            self.generation = g;
        }
    }

    /// Frees the slots of modules dropped since it last looked: in its
    /// Worker's table, whichever thread of the Worker compiled them (a
    /// pool Worker serves thread after thread; the page ignores ids it
    /// does not hold).
    fn sweep(&mut self, work: &mut JitWork) {
        // With Workers as CPUs: slots learnt on another processor's
        // Worker are not this one's (the thread moved), nor are the
        // compiles in flight there (asked again here).
        let here = super::cpus::here();
        let on = here.unwrap_or(NOT_MULTIPLEXED);
        if on != self.on {
            self.slots.clear();
            self.pending.clear();
            self.on = on;
        }
        let dead = DEAD.lock().unwrap_or_else(|e| e.into_inner());
        for &id in &dead[self.dead_seen.min(dead.len())..] {
            self.slots.remove(&id);
            self.pending.remove(&id);
            if here.is_none() && super::js::jit_drop(id) {
                work.stale += 1;
            }
        }
        self.dead_seen = dead.len();
        // The Worker's own count: one thread of it hands each id once.
        if let Some(seen) = here.and_then(|k| DEAD_SEEN.get(k as usize)) {
            let from = seen.swap(dead.len(), core::sync::atomic::Ordering::Relaxed);
            for &id in &dead[from.min(dead.len())..] {
                // Dropped while its compile was in flight (or arrived and
                // not yet installed): never installed.
                if super::js::jit_drop(id) {
                    work.stale += 1;
                }
            }
        }
    }

    /// Workers as CPUs, a compile of the thread's in flight: when modules
    /// arrived at its Worker that it has not taken, the thread lets it
    /// take them (its stack suspends while the Worker's event loop runs:
    /// the only place a posted module is received). A thread that never
    /// gives its processor up would otherwise never see its modules.
    fn receive(&mut self, work: &mut JitWork) {
        let Some(words) = super::cpus::here().and_then(|k| ARRIVALS.get(k as usize)) else {
            return;
        };
        if words[ARRIVING].load(Ordering::Acquire) as i32 <= 0 {
            return;
        }
        let started = crate::nt::platform::monotonic_ns();
        super::js::jit_receive(words.as_ptr() as usize);
        work.receives += 1;
        work.receive_ns += crate::nt::platform::monotonic_ns().saturating_sub(started);
    }

    /// Its compiles in flight, asked about again once its Worker took
    /// arrivals since it last asked (`TAKEN` moved), after the dropped
    /// list's news: those that arrived installed, those refused
    /// forgotten. A module the thread does not
    /// reach again leaves its list so, and the instructions interpreted
    /// after are not counted as while compiling.
    fn refresh(&mut self, work: &mut JitWork) {
        let Some(words) = super::cpus::here().and_then(|k| ARRIVALS.get(k as usize)) else {
            return;
        };
        let taken = words[TAKEN].load(Ordering::Acquire);
        if self.pending.values().all(|&(seen, _)| seen == taken) {
            return;
        }
        // Those dropped meanwhile first: out of the list, and the Worker
        // told (it forgets them). The rest were live a moment ago, as a
        // lookup's are.
        self.sweep(work);
        let at = words.as_ptr() as usize;
        let now = crate::nt::platform::monotonic_ns();
        self.pending.retain(|&id, (seen, asked)| {
            if *seen == taken {
                return true;
            }
            match super::js::jit_bind(id, &[], at) {
                super::js::PENDING_NEW | super::js::PENDING => {
                    *seen = taken;
                    true
                }
                0 => false,
                slot => {
                    work.arrived += 1;
                    work.arrival_ns += now.saturating_sub(*asked);
                    self.slots.insert(id, slot);
                    false
                }
            }
        });
    }

    /// The TLB entries a MEM exit's access needs (`ctx.exit_va`,
    /// `ctx.exit_kind`), as the program may access those pages: whether
    /// the access is now covered (else the interpreter runs it and
    /// raises its fault, or finds the page guarded for its code).
    fn fill<M: Mirror>(&mut self, space: &SpaceLock<M>, work: &mut JitWork) -> bool {
        let va = self.ctx.exit_va;
        let size = u64::from(self.ctx.exit_kind & 0xff).max(1);
        let write = self.ctx.exit_kind & ctx::MEM_WRITE != 0;
        let (first, last) = (page_of(va), page_of(va.wrapping_add(size - 1)));
        // An access crossing pages never matches one entry: interpreted.
        if first != last {
            return false;
        }
        let Some((host, flags)) = space.host_page(first) else { return false };
        if !flags.user {
            return false;
        }
        // Guarded code pages report read-only (`SoftSpace::host_page`).
        let writable = flags.writable;
        let at = ctx::tlb_slot(first);
        self.tlb[at..at + ctx::TLB_ENTRY as usize].copy_from_slice(&ctx::tlb_entry(
            first,
            host as u32,
            true,
            writable,
        ));
        work.fills += 1;
        !write || writable
    }
}

/// A module's `run` as the table holds it.
type RunFn = extern "C" fn(u32, u32) -> i32;

/// Calls the `run` in slot `slot` of this Worker's function table.
fn call(slot: u32, ctx: *mut Ctx, block: u32) -> i32 {
    // SAFETY: on wasm32 a function pointer is an index into the module's
    // function table; `slot` is one wasm/js/x64wasm.mjs filled with an
    // instance's exported `run`, of type (i32, i32) -> i32, which is
    // `RunFn`'s. `call_indirect` checks the type at the call (a wrong
    // one traps, it is never run as another). The callee reads and
    // writes only the context block at `ctx`, the TLB it names and the
    // guest pages the TLB maps (x64wasm's ABI), all in linear memory
    // this thread owns or the program's frames.
    let f: RunFn = unsafe { core::mem::transmute::<usize, RunFn>(slot as usize) };
    f(ctx as usize as u32, block)
}

/// What `slot_of` found.
enum Slot {
    /// In this Worker's table.
    Ready(u32),
    /// Compiling off the thread: the interpreter runs the region
    /// meanwhile.
    Pending,
    /// The Worker could not compile it (the page's reason in its log).
    Refused,
}

/// The slot of module `id` in this Worker's table: compiled from `bytes`
/// (or the cache's) if the Worker has not got it, on the thread or, with
/// Workers as CPUs, off it (`Slot::Pending` until it arrived).
fn slot_of<M: Mirror>(
    t: &mut Thread,
    space: &SpaceLock<M>,
    id: u32,
    bytes: Option<Vec<u8>>,
    work: &mut JitWork,
) -> Slot {
    if let Some(&slot) = t.slots.get(&id) {
        return Slot::Ready(slot);
    }
    // `x64wasm=diff` compiles on the thread: which blocks it compares
    // must not depend on when a compile Worker answers.
    let words = super::cpus::here()
        .filter(|_| OFF_THREAD.load(Ordering::Relaxed) != 0 && !diffing())
        .and_then(|k| ARRIVALS.get(k as usize));
    let taken = words.map_or(0, |w| w[TAKEN].load(Ordering::Acquire));
    let asked = t.pending.get(&id).copied();
    if asked.is_some_and(|(seen, _)| seen == taken) {
        return Slot::Pending;
    }
    // Asked before: the Worker has its bytes (or forgot them: 0, then
    // asked again with them).
    let bytes = match (asked, bytes) {
        (Some(_), _) => Vec::new(),
        (None, Some(b)) => b,
        (None, None) => match space.lock().jit.bytes_of(id) {
            Some(b) => b,
            None => return Slot::Refused,
        },
    };
    let at = words.map_or(0, |w| w.as_ptr() as usize);
    let started = crate::nt::platform::monotonic_ns();
    let slot = super::js::jit_bind(id, &bytes, at);
    match slot {
        super::js::PENDING_NEW | super::js::PENDING => {
            if slot == super::js::PENDING_NEW {
                work.compiles_off += 1;
            }
            t.pending.insert(id, (taken, asked.map_or(started, |(_, at)| at)));
            return Slot::Pending;
        }
        _ => {}
    }
    if let Some((_, at)) = t.pending.remove(&id)
        && slot != 0
    {
        work.arrived += 1;
        work.arrival_ns += started.saturating_sub(at);
    }
    if !bytes.is_empty() && at == 0 {
        work.compiles += 1;
        work.compile_ns += crate::nt::platform::monotonic_ns().saturating_sub(started);
    }
    if slot == 0 {
        return Slot::Refused;
    }
    t.slots.insert(id, slot);
    Slot::Ready(slot)
}

/// One instruction in the interpreter; an exit other than the budget's
/// ends the run.
fn one(
    interpret: &mut Interpret<'_>,
    cpu: &mut Cpu,
    work: &mut JitWork,
    left: &mut u64,
) -> Option<Exit> {
    work.interpreted += 1;
    if COMPILING.with(core::cell::Cell::get) {
        work.while_compiling += 1;
    }
    *left = left.saturating_sub(1);
    match interpret(cpu, 1, None) {
        Exit::Budget => None,
        e => Some(e),
    }
}

/// Runs the thread from `cpu` for about `budget` instructions, in
/// translated code where there is some (`GuestSpace::run_translated` of
/// the web platform's space): how it stopped. None: off.
pub fn run<M: Mirror>(
    space: &SpaceLock<M>,
    cpu: &mut Cpu,
    budget: u64,
    work: &mut JitWork,
    interpret: &mut Interpret<'_>,
) -> Option<Exit> {
    if !enabled() {
        return None;
    }
    THREAD.with(|t| {
        let mut t = t.borrow_mut();
        if t.is_none() {
            *t = Thread::new();
        }
        // No memory for its context block: the interpreter runs it.
        let t = t.as_mut()?;
        Some(run_with(t, space, cpu, budget, work, interpret))
    })
}

fn run_with<M: Mirror>(
    t: &mut Thread,
    space: &SpaceLock<M>,
    cpu: &mut Cpu,
    budget: u64,
    work: &mut JitWork,
    interpret: &mut Interpret<'_>,
) -> Exit {
    t.sweep(work);
    let mut left = budget;
    // Whether rip was reached by a branch (a region starts there): at a
    // NEXT exit, or when the interpreter's last instruction branched.
    let mut branched = true;
    while left > 0 {
        // A compile of its in flight: what arrived taken first, and
        // those of its modules installed.
        if !t.pending.is_empty() {
            t.receive(work);
            t.refresh(work);
        }
        COMPILING.with(|c| c.set(!t.pending.is_empty()));
        // The trap flag: the interpreter traps after each instruction.
        if cpu.rflags() & x64emu::flags::TF != 0 {
            if let Some(e) = one(interpret, cpu, work, &mut left) {
                return e;
            }
            continue;
        }
        let found = {
            let mut s = space.lock();
            let found = Cache::find(&mut *s, cpu.rip, branched, work);
            s.jit.take_pending(work);
            // The generation the block is entered with, taken while the
            // lookup's lock holds it: a mapping change after the lookup
            // (another CPU unmapping the block's page, which drops its
            // module) moves it, and the block's entry check leaves
            // before running anything. Taken after the lock, a change
            // between the two went unseen and a dropped module ran.
            t.sync(space);
            found
        };
        let (id, index, insns, bytes) = match found {
            Found::Block { id, index, insns, bytes } => (id, index, insns, bytes),
            Found::Interpret(key) => {
                work.top.count(key, 1);
                let at = cpu.branch_at;
                if let Some(e) = one(interpret, cpu, work, &mut left) {
                    return e;
                }
                branched = cpu.branch_at != at;
                continue;
            }
        };
        let slot = match slot_of(t, space, id, bytes, work) {
            Slot::Ready(slot) => slot,
            pending_or_refused => {
                // Compiling off the thread: the interpreter runs the
                // region meanwhile. Refused by this Worker: the
                // interpreter, this time (counted: a module the page
                // refuses is a bug).
                match pending_or_refused {
                    Slot::Refused => work.no_room += 1,
                    _ => COMPILING.with(|c| c.set(true)),
                }
                let at = cpu.branch_at;
                if let Some(e) = one(interpret, cpu, work, &mut left) {
                    return e;
                }
                branched = cpu.branch_at != at;
                continue;
            }
        };
        // `x64wasm=diff`: one block, the interpreter's run of it first.
        let shadow = if diffing() { Shadow::run(cpu, insns, interpret, work) } else { None };
        let given: i64 = if diffing() { 1 } else { left.min(i64::MAX as u64) as i64 };
        t.ctx.load(cpu);
        t.ctx.budget = given;
        t.ctx.tlb = t.tlb.as_ptr() as usize as u32;
        t.ctx.stop_at = super::threads::stop_word() as u32;
        t.ctx.gen_at = space.generation_word() as u32;
        t.ctx.gen_ = t.generation as u32;
        t.ctx.ran = 0;
        t.mark.enter(space.generation_word());
        let code = call(slot, core::ptr::addr_of_mut!(*t.ctx), index);
        t.mark.leave();
        work.entries += 1;
        if counting_blocks() && t.ctx.ran != 0 {
            work.ran_blocks += space.lock().jit.ran(id, t.ctx.ran);
        }
        let ran = given.saturating_sub(t.ctx.budget).max(0) as u64;
        if let Err(bad) = t.ctx.store(cpu) {
            return broken(cpu, id, index, "a flags record it cannot write", bad, left, interpret);
        }
        work.retired += ran;
        left = left.saturating_sub(ran);
        if let Some(sh) = &shadow {
            sh.check(space, cpu, code, ran, id, index, work);
        }
        match code {
            ctx::exit::NEXT => {
                work.next_exits += 1;
                branched = true;
            }
            ctx::exit::BUDGET => {
                if t.ctx.budget <= 0 {
                    if !diffing() {
                        work.budget_exits += 1;
                        return Exit::Budget;
                    }
                    // Diff mode's one block: the next.
                    branched = true;
                } else if super::threads::stop_requested() {
                    // Another thread asked it to pass through the
                    // user-return hook: the interpreter's loop takes it.
                    work.irq_exits += 1;
                    return Exit::Budget;
                } else {
                    // The space's generation moved: the TLB again.
                    branched = true;
                }
            }
            ctx::exit::INTERP => {
                work.interp_exits += 1;
                let key = space.lock().jit.stops.get(&cpu.rip).copied().unwrap_or(0);
                work.top.count(key, 1);
                if let Some(e) = one(interpret, cpu, work, &mut left) {
                    return e;
                }
                branched = true;
            }
            ctx::exit::MEM => {
                work.mem_exits += 1;
                // Nothing of the instruction ran. The entry, then the
                // instruction in the interpreter (rip is inside a block,
                // which no module enters): it raises the fault, or finds
                // the page guarded and drops its modules.
                if !t.fill(space, work) {
                    work.faults += 1;
                }
                if let Some(e) = one(interpret, cpu, work, &mut left) {
                    return e;
                }
                branched = true;
            }
            other => {
                return broken(
                    cpu,
                    id,
                    index,
                    "an exit it has no use for",
                    other as u32,
                    left,
                    interpret,
                );
            }
        }
    }
    Exit::Budget
}

/// Translated code did what it cannot: said with what explains it, the
/// translator turned off (for every thread) and the thread interpreted
/// from its state before the call (`Ctx::store` changed nothing).
fn broken(
    cpu: &mut Cpu,
    id: u32,
    index: u32,
    what: &str,
    value: u32,
    left: u64,
    interpret: &mut Interpret<'_>,
) -> Exit {
    crate::error!(
        "x64wasm: module {id} block {index} at rip {:#x} returned {what} ({value:#x}); \
         x64wasm is off from now on (x64wasm=diff on the same run says which instruction)",
        cpu.rip
    );
    MODE.store(OFF, Ordering::Relaxed);
    interpret(cpu, left.max(1), None)
}

// ---- x64wasm=diff ----------------------------------------------------------

/// The interpreter's run of a block on a shadow (nothing written, its
/// stores logged), before the module runs it.
struct Shadow {
    entry: u64,
    cpu: Cpu,
    exit: Exit,
    insns: u32,
    log: StoreLog,
}

/// Divergences reported at length in a run (the rest are counted).
static REPORTED: AtomicU32 = AtomicU32::new(0);
const REPORTS: u32 = 4;

/// What a block and its shadow disagreed on first.
#[derive(Clone, Copy)]
enum Diff {
    /// The interpreter stopped inside the block (a fault, a system
    /// call) where the module ran all of it.
    Exit,
    Reg(usize),
    Rip,
    Flags,
    Xmm(usize),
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
    ) -> Option<Shadow> {
        if crate::nt::process::current().is_some_and(|p| p.thread_count() > 1) {
            work.uncompared += 1;
            return None;
        }
        let mut shadow = cpu.clone();
        let mut log = StoreLog::new();
        let exit = interpret(&mut shadow, u64::from(insns), Some(&mut log));
        Some(Shadow { entry: cpu.rip, cpu: shadow, exit, insns, log })
    }

    /// The module's result against the shadow's: registers, rip, RFLAGS
    /// (the record converted), the XMM registers and MXCSR, and each byte the shadow stored as memory
    /// now holds it. Compared only when the block ran all of it (an exit
    /// inside it, MEM or INTERP before its end, leaves the shadow ahead;
    /// a REP string ends a block, and its iterations count past the
    /// block's instructions on both sides) and read none of
    /// KUSER_SHARED_DATA's clocks.
    #[allow(clippy::too_many_arguments)]
    fn check<M: Mirror>(
        &self,
        space: &SpaceLock<M>,
        cpu: &Cpu,
        code: i32,
        ran: u64,
        id: u32,
        index: u32,
        work: &mut JitWork,
    ) {
        // A block that read KUSER_SHARED_DATA's clocks saw other times
        // than its shadow did (`StoreLog::clock`): nothing to compare, as
        // in the aarch64 JIT's diff mode.
        if self.log.full || self.log.clock || ran < u64::from(self.insns) || code == ctx::exit::MEM
        {
            work.uncompared += 1;
            return;
        }
        work.compared += 1;
        let what = if self.exit != Exit::Budget {
            Some(Diff::Exit)
        } else if let Some(r) = (0..16).find(|&r| cpu.gpr[r] != self.cpu.gpr[r]) {
            Some(Diff::Reg(r))
        } else if cpu.rip != self.cpu.rip {
            Some(Diff::Rip)
        } else if cpu.rflags() != self.cpu.rflags() {
            Some(Diff::Flags)
        } else if let Some(r) = (0..16).find(|&r| cpu.xmm[r] != self.cpu.xmm[r]) {
            Some(Diff::Xmm(r))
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
            self.report(space, cpu, id, index, what);
        }
    }

    /// The divergence said with what explains it: the difference, both
    /// sides' registers and flags records, the block's guest bytes.
    fn report<M: Mirror>(&self, space: &SpaceLock<M>, cpu: &Cpu, id: u32, index: u32, what: Diff) {
        let rip = self.entry;
        let process = crate::nt::process::current();
        let name = process.as_ref().map_or("?", |p| p.name);
        match what {
            Diff::Exit => crate::warn!(
                "x64wasm: diverged at {rip:#x} in {name} (module {id} block {index}, {} \
                 instructions): the module ran the block, the interpreter stopped with {:?}",
                self.insns,
                self.exit
            ),
            Diff::Reg(r) => crate::warn!(
                "x64wasm: diverged at {rip:#x} in {name} (module {id} block {index}, {} \
                 instructions): register {r} translated {:#x}, interpreted {:#x}",
                self.insns,
                cpu.gpr[r],
                self.cpu.gpr[r]
            ),
            Diff::Rip => crate::warn!(
                "x64wasm: diverged at {rip:#x} in {name} (module {id} block {index}, {} \
                 instructions): rip translated {:#x}, interpreted {:#x}",
                self.insns,
                cpu.rip,
                self.cpu.rip
            ),
            Diff::Flags => crate::warn!(
                "x64wasm: diverged at {rip:#x} in {name} (module {id} block {index}, {} \
                 instructions): rflags translated {:#x}, interpreted {:#x}",
                self.insns,
                cpu.rflags(),
                self.cpu.rflags()
            ),
            Diff::Xmm(r) => crate::warn!(
                "x64wasm: diverged at {rip:#x} in {name} (module {id} block {index}, {} \
                 instructions): xmm{r} translated {:#034x}, interpreted {:#034x}",
                self.insns,
                cpu.xmm[r],
                self.cpu.xmm[r]
            ),
            Diff::Mxcsr => crate::warn!(
                "x64wasm: diverged at {rip:#x} in {name} (module {id} block {index}, {} \
                 instructions): mxcsr translated {:#x}, interpreted {:#x}",
                self.insns,
                cpu.mxcsr,
                self.cpu.mxcsr
            ),
            Diff::Store(addr, got, want) => crate::warn!(
                "x64wasm: diverged at {rip:#x} in {name} (module {id} block {index}, {} \
                 instructions): the byte at {addr:#x} holds {got:x?} after the block, the \
                 interpreter stored {want:#x}",
                self.insns
            ),
        }
        crate::info!("x64wasm: diverged at {rip:#x}: translated {}", Regs(cpu));
        crate::info!("x64wasm: diverged at {rip:#x}: interpreted {}", Regs(&self.cpu));
        let mut bytes = [0u8; 128];
        let len = space.lock().jit.guest_len(id, index).min(bytes.len());
        let got = if space.lock().read(rip, &mut bytes[..len]).is_ok() { len } else { 0 };
        crate::info!(
            "x64wasm: diverged at {rip:#x}: guest bytes ({len} in the block) {}",
            Hex(&bytes[..got])
        );
    }
}

/// A thread's registers and flags record on one line.
struct Regs<'a>(&'a Cpu);

impl core::fmt::Display for Regs<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (r, v) in self.0.gpr.iter().enumerate() {
            write!(f, "r{r}={v:#x} ")?;
        }
        write!(f, "rip={:#x} rflags={:#x} record {:?}", self.0.rip, self.0.rflags(), self.0.flags)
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
