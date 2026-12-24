//! The x86-64 interpreter's platform side (ARCHITECTURE "The x86-64
//! interpreter"): a thread's program code runs in `x64emu` instead of on
//! the processor, its memory reached through the process's address space
//! (`GuestSpace`: a software TLB over the space's page map, the frames'
//! bytes through the HHDM; never the program's own mapping), its system
//! calls and exceptions handed to the platform (`Host`) as the
//! processor's would be. Used by gala-um's `--interp` (hosted/entry.rs),
//! the web platform (web/entry.rs) and the aarch64 kernel's x64
//! processes (`arch::aarch64::x64`; ARCHITECTURE "x64 programs on
//! ARM64").
//!
//! The thread's x87/SSE state is the platform's to keep whenever the
//! interpreter is not running (`Host::load_fx`, `Host::store_fx`): before
//! the thread's first entry and while the NT layer serves a system call
//! or an exception, which is when the NT layer reads and writes it. The
//! host platforms keep it in `FX` (`xsave`/`xrstor`/`set_mxcsr`); the
//! aarch64 kernel in the thread's own FP/SIMD registers.
//!
//! A translation is checked against the space's generation at every
//! access, so an access that checked it just before another thread
//! unmapped the page still lands in the frame: every call of the
//! interpreter is bracketed by `mm::reach::enter` and `leave`, and a
//! frame a user space unmapped is freed only once no thread that was
//! inside then still is (`mm::reach`, the deferred frame frees).

use core::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};

use x64emu::{Bus, Cpu, Exit, MemFault};

use crate::arch::code_fetch;
use crate::arch::x64_frames::UserRegs;
use crate::arch::x64_frames::xstate::LEGACY_SIZE;
use crate::mm::paging::PageFlags;

/// The software TLB's entries (direct-mapped by page number).
const TLB_ENTRIES: usize = 256;
const PAGE: u64 = 0x1000;

/// A process's address space as the interpreter reaches it.
pub trait GuestSpace {
    /// Moves with every change to a page that was mapped (replaced,
    /// protected, unmapped, moved): the translations made under another
    /// value are stale. Read without the space's lock.
    fn generation(&self) -> u64;
    /// The page at `page` (page-aligned): the address of its frame's bytes
    /// in the HHDM, and its flags.
    fn host_page(&self, page: u64) -> Option<(usize, PageFlags)>;
    /// A write to `page` found it read-only: if that is the x64 JIT's
    /// write protection of translated code (`jit_wp`), the translations
    /// are dropped and the page made writable again (true: look again).
    fn code_written(&self, _page: u64) -> bool {
        false
    }
    /// Runs the thread from `cpu` in the space's translated code (the x64
    /// JIT: the aarch64 kernel's, on unless `x64jit=off`) for about `budget` guest
    /// instructions, `interpret` running `n` instructions for it in the
    /// interpreter (what the JIT leaves to it; with a `StoreLog`, on a
    /// shadow that writes nothing and logs its stores: `x64jit=diff`): how
    /// it stopped, its work in `work`. None: no JIT here, the interpreter
    /// runs the budget.
    fn run_translated(
        &self,
        _cpu: &mut Cpu,
        _budget: u64,
        _work: &mut JitWork,
        _interpret: &mut Interpret<'_>,
    ) -> Option<Exit> {
        None
    }
    /// Whether `run_translated` takes 32-bit code (a WOW64 thread's) as
    /// well; else the interpreter runs it.
    fn translates_compat(&self) -> bool {
        false
    }
}

/// What the platform does when interpreted code leaves the interpreter.
/// Each returns the registers the thread resumes with, after the
/// platform's user-return hook.
pub trait Host {
    /// Instructions between looks at what is pending for the thread
    /// (`take_interrupt`: a suspension, an APC) and accounts.
    const BUDGET: u64 = 100_000;
    /// SYSCALL: `regs` with rip after the instruction (and rcx and r11
    /// holding it and the flags), `number` from rax.
    fn syscall(regs: &UserRegs, number: u64) -> UserRegs;
    /// A processor exception (`cr2`: a page fault's address).
    fn exception(regs: &UserRegs, vector: u64, error: u64, cr2: Option<u64>) -> UserRegs;
    /// A processor exception in code of segment `cs` (`x64emu::cpu::CS64`,
    /// or `CS32`: a WOW64 thread's 32-bit code): the registers and the code
    /// segment the thread goes on with (the NT layer hands an exception in
    /// 32-bit code to wow64.dll's 64-bit dispatcher). Where the platform
    /// runs no 32-bit code, `exception`'s.
    fn exception_in(
        regs: &UserRegs,
        cs: u16,
        vector: u64,
        error: u64,
        cr2: Option<u64>,
    ) -> (UserRegs, u16) {
        (Self::exception(regs, vector, error, cr2), cs)
    }
    /// Something asked the thread to pass through the user-return hook.
    fn interrupted(regs: &UserRegs) -> UserRegs;
    /// `interrupted` in code of segment `cs` (32-bit code: a suspended
    /// thread is parked as one stopped in compatibility mode).
    fn interrupted_in(regs: &UserRegs, cs: u16) -> UserRegs {
        let _ = cs;
        Self::interrupted(regs)
    }
    /// The FS base the thread starts with: a WOW64 thread's TEB32 (32-bit
    /// code's FS); 0 for a 64-bit one (Windows' x64 code has no use for FS).
    fn fs_base() -> u64 {
        0
    }
    /// The FS and GS bases the thread goes on with after the platform
    /// ran (a system call, an exception), from `fs` and `gs`, those it
    /// had: where a call can change them (a Linux thread's arch_prctl,
    /// gala-um's `--interp`) the platform's; else unchanged.
    fn user_bases(fs: u64, gs: u64) -> (u64, u64) {
        (fs, gs)
    }
    /// Whether the thread is to pass through the hook now (asked since
    /// the last call).
    fn take_interrupt() -> bool;
    /// A user-mode boundary: the top of the thread's loop, `cpu` whole
    /// (every register, the mode, the x87/SSE state) between two of its
    /// instructions, after the user-return hook of whatever left the
    /// interpreter (a system call, an exception, a budget's end), no lock
    /// held, outside `mm::reach` and translated code. Where a platform
    /// that hands out processors itself preempts the thread (the web
    /// platform's, kernel/src/web/cpus.rs), and where it may move the
    /// thread to another host thread: it keeps `cpu` and never returns,
    /// and `resume` goes on from it there. Nothing elsewhere: the kernel's
    /// tick preempts, gala-um's host does.
    fn boundary(_cpu: &Cpu) {}
    /// The thread's x87/SSE state (an FXSAVE image) as the NT layer left
    /// it, before the interpreter runs again.
    #[cfg(host_std)]
    fn load_fx(fx: &mut [u8; LEGACY_SIZE]) {
        FX.with(|f| *fx = *f.borrow());
    }
    #[cfg(not(host_std))]
    fn load_fx(fx: &mut [u8; LEGACY_SIZE]);
    /// Keeps the state the interpreter leaves with for the NT layer.
    #[cfg(host_std)]
    fn store_fx(fx: &[u8; LEGACY_SIZE]) {
        FX.with(|f| *f.borrow_mut() = *fx);
    }
    #[cfg(not(host_std))]
    fn store_fx(fx: &[u8; LEGACY_SIZE]);
    /// Adds a budget's (or a part's) work to the counters it is reported
    /// in: the run's on the host platforms (`report`), the process's on
    /// the aarch64 kernel.
    #[cfg(host_std)]
    fn account(work: &Work) {
        TOTALS.add(work);
    }
    #[cfg(not(host_std))]
    fn account(work: &Work);
    /// The thread is about to run program code at `rip` (each budget);
    /// `None`: it has left the interpreter for the NT layer.
    fn running_at(_rip: Option<u64>) {}
}

#[cfg(host_std)]
std::thread_local! {
    /// The thread's FXSAVE image while the interpreter is not running.
    static FX: core::cell::RefCell<[u8; LEGACY_SIZE]> =
        core::cell::RefCell::new(*crate::arch::x64_frames::xstate::XState::initial().legacy());
}

/// The program's x87/SSE state (no AVX: the profile has no XSAVE).
#[cfg(host_std)]
pub fn xsave() -> crate::arch::x64_frames::xstate::XState {
    FX.with(|f| crate::arch::x64_frames::xstate::XState::from_legacy(&f.borrow()))
}

/// Makes `state`'s x87/SSE part what the program resumes with.
#[cfg(host_std)]
pub fn xrstor(state: &crate::arch::x64_frames::xstate::XState) {
    FX.with(|f| *f.borrow_mut() = *state.legacy());
}

#[cfg(host_std)]
pub fn set_mxcsr(value: u32) {
    FX.with(|f| f.borrow_mut()[24..28].copy_from_slice(&value.to_le_bytes()));
}

/// The state components programs can use under the interpreter.
pub fn xstate_enabled() -> u64 {
    crate::arch::x64_frames::xstate::LEGACY
}

/// The guest's CPUID (`x64emu::cpuid`, the one profile).
pub fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    x64emu::cpuid::query(leaf, sub)
}

// ---- counters ---------------------------------------------------------

/// Work counted while program code ran: a budget's, added to a
/// `Counters` (`Host::account`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Work {
    pub retired: u64,
    pub nanos: u64,
    pub syscalls: u64,
    pub exceptions: u64,
    pub unimplemented: u64,
    pub tlb_misses: u64,
    pub tlb_lookups: u64,
    /// The JIT's part (`GuestSpace::run_translated`), where there is one.
    pub jit: JitWork,
}

/// What the x64 JIT did in a budget (ARCHITECTURE "The x64 JIT on
/// ARM64"; the `x64jit:` line).
#[derive(Clone, Copy, Debug, Default)]
pub struct JitWork {
    /// Guest instructions retired in translated code; of them, in 32-bit
    /// code's blocks (a WOW64 thread's).
    pub retired: u64,
    pub retired32: u64,
    /// Entries into translated code (each a chain of blocks, until an
    /// exit the kernel must see).
    pub entries: u64,
    /// Blocks translated, the guest instructions in them, the host
    /// words they took.
    pub blocks: u64,
    pub translated: u64,
    pub words: u64,
    /// Of the blocks, 32-bit code's.
    pub blocks32: u64,
    /// Instructions the interpreter ran for it: left to it by a block
    /// (an INTERP exit, a refused first instruction, an unaligned
    /// ordered access, a trap flag).
    pub interpreted: u64,
    /// Faults in translated code mapped back to a guest instruction.
    pub faults: u64,
    /// Alignment faults of ordered accesses and atomics (each then
    /// interpreted), and the blocks dropped to be translated again with
    /// the faulting instruction's accesses plain (`jit::Cache::unaligned`).
    pub unaligned: u64,
    pub by_unaligned: u64,
    /// Blocks not translated for want of room (the cache full) or memory.
    pub no_room: u64,
    /// Blocks dropped because their code was written (the page's write
    /// protection hit), its mapping changed (unmapped, replaced,
    /// protected, moved), NtFlushInstructionCache, or the cache was full.
    pub by_write: u64,
    pub by_mapping: u64,
    pub by_flush: u64,
    pub by_full: u64,
    /// Pages left to the interpreter for being written again and again.
    pub hot: u64,
    /// Words of the cache written again after their blocks were dropped.
    pub reused: u64,
    /// Direct exits linked to their target, links undone (the target
    /// dropped), lookup-table slots filled at a miss.
    pub links: u64,
    pub unlinked: u64,
    pub fills: u64,
    /// Chains ended by the budget, and at the next block after an IRQ.
    pub budget_exits: u64,
    pub irq_exits: u64,
    /// `x64jit=diff` (`x64wasm=diff` on the web): blocks run by the
    /// interpreter on a shadow too and compared, those that diverged,
    /// those not compared (another thread in the process, a store log too
    /// long, a read of KUSER_SHARED_DATA's clocks: `StoreLog::clock`).
    pub compared: u64,
    pub diverged: u64,
    pub uncompared: u64,
    /// The web platform's translator (`web::jit`; the `x64wasm:` line):
    /// modules made, modules a Worker compiled and instantiated and the
    /// time that took (`gala_jit_bind`), and the module's exits by kind
    /// (NEXT: a branch it has no block for; INTERP: an instruction left
    /// to the interpreter; MEM: an access its TLB did not cover).
    pub modules: u64,
    pub compiles: u64,
    pub compile_ns: u64,
    /// Compiling off the thread (Workers as CPUs: a compile Worker
    /// compiles a module and its functions while the thread runs the
    /// region interpreted): modules handed to it, the thread's waits for
    /// those that arrived to be installed (its stack suspended while its
    /// Worker takes them) and their time, modules dropped while their
    /// compile was in flight (never installed), and instructions the
    /// interpreter ran while one of the thread's compiles was in flight.
    pub compiles_off: u64,
    pub receives: u64,
    pub receive_ns: u64,
    pub stale: u64,
    pub while_compiling: u64,
    /// Of those, the modules that arrived and were installed, and the
    /// time from the thread's hand-off to its install (the latency the
    /// interpreter covers).
    pub arrived: u64,
    pub arrival_ns: u64,
    /// Of `by_write`, the web platform's modules whose code another
    /// thread changed between the translator's read and the guard of its
    /// pages: found by the second read (`jit::Cache::find`), never run.
    pub changed_while_made: u64,
    /// With `x64wasm_blocks=on`: blocks seen running (each counted once,
    /// at its first run: `Options::blocks_run`), of `blocks` translated.
    pub ran_blocks: u64,
    pub next_exits: u64,
    pub interp_exits: u64,
    pub mem_exits: u64,
    /// The instructions left to the interpreter, by opcode, counted each
    /// time one runs (the ledger's rows count them once, at their
    /// block's translation): what to translate next.
    pub top: Top,
}

/// How many opcodes `Top` keeps.
const TOP: usize = 16;

/// The opcodes run most often, approximately: the "space-saving" count
/// (a new opcode takes the least counted one's place, with its count
/// plus one), exact for any opcode counted more often than the total
/// over `TOP`. Keys are `insn_key`'s (0 an empty place).
#[derive(Clone, Copy, Debug, Default)]
pub struct Top([(u32, u64); TOP]);

impl Top {
    pub fn count(&mut self, key: u32, n: u64) {
        if key == 0 || n == 0 {
            return;
        }
        let mut least = 0;
        for i in 0..TOP {
            let (k, c) = self.0[i];
            if k == key {
                self.0[i].1 = c + n;
                return;
            }
            if k == 0 {
                self.0[i] = (key, n);
                return;
            }
            if c < self.0[least].1 {
                least = i;
            }
        }
        self.0[least] = (key, self.0[least].1 + n);
    }

    fn merge(&mut self, other: &Top) {
        for &(k, c) in &other.0 {
            self.count(k, c);
        }
    }

    fn is_empty(&self) -> bool {
        self.0[0].0 == 0
    }

    /// The kept opcodes, most counted first.
    fn sorted(&self) -> [(u32, u64); TOP] {
        let mut s = self.0;
        s.sort_unstable_by_key(|e| core::cmp::Reverse(e.1));
        s
    }
}

/// `Top`'s key of an instruction: its mandatory prefix, map, opcode and
/// (for a group's opcode, where it names the operation) ModRM.reg, as
/// `insn_name` spells them; `KEY_UNDECODED` when it does not decode.
/// (The JITs': the aarch64 kernel's and the web platform's.)
#[cfg(feature = "web")]
pub(crate) fn insn_key(bytes: &[u8; 15], len: u8) -> u32 {
    insn_key_in(bytes, len, false)
}

/// `insn_key` of an instruction of 32-bit code (`m32`: decoded as such,
/// where 40-4F are INC and DEC) or 64-bit code.
#[cfg(any(emulates_x64, feature = "web"))]
pub(crate) fn insn_key_in(bytes: &[u8; 15], len: u8, m32: bool) -> u32 {
    use x64emu::decode::Map;
    let Ok(i) = x64emu::decode::decode_in(&bytes[..usize::from(len.max(1))], m32) else {
        return KEY_UNDECODED;
    };
    let prefix = match (i.rep, i.pfx & x64emu::decode::OPSIZE != 0) {
        (0xf3, _) => 2,
        (0xf2, _) => 3,
        (_, true) => 1,
        _ => 0,
    };
    let map = match i.map {
        Map::Primary => 0,
        Map::M0F => 1,
        Map::M0F38 => 2,
        Map::M0F3A => 3,
        Map::Vex => 4,
    };
    // ModRM.reg is a register operand for most opcodes outside the
    // primary map: kept only where it is a group's operation.
    let group = i.has_modrm
        && match i.map {
            Map::Primary => true,
            Map::M0F => matches!(i.op, 0x00 | 0x01 | 0x18 | 0x71..=0x73 | 0xae | 0xba | 0xc7),
            _ => false,
        };
    let ext = if group { 8 | u32::from(i.ext()) } else { 0 };
    KEY_VALID | prefix << 21 | map << 18 | u32::from(i.op) << 10 | ext
}

#[cfg(any(emulates_x64, feature = "web"))]
const KEY_VALID: u32 = 1 << 23;
const KEY_UNDECODED: u32 = 1;
/// `Top`'s key of an instruction interpreted because its page is
/// (`HOT_WRITES`): any opcode.
pub(crate) const KEY_HOT_PAGE: u32 = 2;

/// An `insn_key` as text (`66 0f 6f`, `c1 /5`).
struct KeyName(u32);

impl core::fmt::Display for KeyName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let k = self.0;
        if k == KEY_UNDECODED {
            return f.write_str("(undecoded)");
        }
        if k == KEY_HOT_PAGE {
            return f.write_str("(a written page's)");
        }
        match k >> 21 & 3 {
            1 => f.write_str("66 ")?,
            2 => f.write_str("f3 ")?,
            3 => f.write_str("f2 ")?,
            _ => {}
        }
        match k >> 18 & 7 {
            1 => f.write_str("0f ")?,
            2 => f.write_str("0f 38 ")?,
            3 => f.write_str("0f 3a ")?,
            4 => f.write_str("c4 ")?,
            _ => {}
        }
        write!(f, "{:02x}", k >> 10 & 0xff)?;
        if k & 8 != 0 {
            write!(f, " /{}", k & 7)?;
        }
        Ok(())
    }
}

/// `Top` as the `x64jit:` line's list (`c1 /5 1234, 0f 11 99`).
struct TopList<'a>(&'a Top);

impl core::fmt::Display for TopList<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut first = true;
        for (k, c) in self.0.sorted() {
            if k == 0 {
                break;
            }
            if !first {
                f.write_str(", ")?;
            }
            first = false;
            write!(f, "{} {c}", KeyName(k))?;
        }
        Ok(())
    }
}

impl JitWork {
    fn any(&self) -> bool {
        self.entries | self.blocks | self.interpreted | self.no_room != 0
    }
}

const JIT_FIELDS: usize = 41;

/// The JIT's counters of a process (`Counters`).
#[derive(Debug)]
struct JitCounters([AtomicU64; JIT_FIELDS]);

impl Default for JitCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl JitCounters {
    const fn new() -> Self {
        JitCounters([const { AtomicU64::new(0) }; JIT_FIELDS])
    }

    fn fields(w: &JitWork) -> [u64; JIT_FIELDS] {
        [
            w.retired,
            w.entries,
            w.blocks,
            w.translated,
            w.words,
            w.interpreted,
            w.faults,
            w.unaligned,
            w.no_room,
            w.by_write,
            w.by_mapping,
            w.by_flush,
            w.by_full,
            w.hot,
            w.reused,
            w.links,
            w.unlinked,
            w.fills,
            w.budget_exits,
            w.irq_exits,
            w.compared,
            w.diverged,
            w.uncompared,
            w.modules,
            w.compiles,
            w.compile_ns,
            w.next_exits,
            w.interp_exits,
            w.mem_exits,
            w.retired32,
            w.blocks32,
            w.by_unaligned,
            w.compiles_off,
            w.receives,
            w.receive_ns,
            w.stale,
            w.while_compiling,
            w.ran_blocks,
            w.arrived,
            w.arrival_ns,
            w.changed_while_made,
        ]
    }

    fn add(&self, w: &JitWork) {
        if !w.any() {
            return;
        }
        for (c, v) in self.0.iter().zip(Self::fields(w)) {
            c.fetch_add(v, Ordering::Relaxed);
        }
    }

    fn load(&self) -> JitWork {
        let v = |i: usize| self.0[i].load(Ordering::Relaxed);
        JitWork {
            retired: v(0),
            entries: v(1),
            blocks: v(2),
            translated: v(3),
            words: v(4),
            interpreted: v(5),
            faults: v(6),
            unaligned: v(7),
            no_room: v(8),
            by_write: v(9),
            by_mapping: v(10),
            by_flush: v(11),
            by_full: v(12),
            hot: v(13),
            reused: v(14),
            links: v(15),
            unlinked: v(16),
            fills: v(17),
            budget_exits: v(18),
            irq_exits: v(19),
            compared: v(20),
            diverged: v(21),
            uncompared: v(22),
            modules: v(23),
            compiles: v(24),
            compile_ns: v(25),
            next_exits: v(26),
            interp_exits: v(27),
            mem_exits: v(28),
            retired32: v(29),
            blocks32: v(30),
            by_unaligned: v(31),
            compiles_off: v(32),
            receives: v(33),
            receive_ns: v(34),
            stale: v(35),
            while_compiling: v(36),
            ran_blocks: v(37),
            arrived: v(38),
            arrival_ns: v(39),
            changed_while_made: v(40),
            top: Top::default(),
        }
    }
}

/// What the interpreter did for a run (gala-um, the web platform) or a
/// process (the aarch64 kernel): the `x64emu:` line.
#[derive(Default)]
pub struct Counters {
    retired: AtomicU64,
    nanos: AtomicU64,
    syscalls: AtomicU64,
    exceptions: AtomicU64,
    unimplemented: AtomicU64,
    tlb_misses: AtomicU64,
    tlb_lookups: AtomicU64,
    jit: JitCounters,
    /// The JIT's `Top` of the process's threads together.
    top: crate::sync::IrqMutex<Top>,
}

impl Counters {
    pub const fn new() -> Self {
        Counters {
            retired: AtomicU64::new(0),
            nanos: AtomicU64::new(0),
            syscalls: AtomicU64::new(0),
            exceptions: AtomicU64::new(0),
            unimplemented: AtomicU64::new(0),
            tlb_misses: AtomicU64::new(0),
            tlb_lookups: AtomicU64::new(0),
            jit: JitCounters::new(),
            top: crate::sync::IrqMutex::new(Top([(0, 0); TOP])),
        }
    }

    pub fn add(&self, w: &Work) {
        self.retired.fetch_add(w.retired, Ordering::Relaxed);
        self.nanos.fetch_add(w.nanos, Ordering::Relaxed);
        self.syscalls.fetch_add(w.syscalls, Ordering::Relaxed);
        self.exceptions.fetch_add(w.exceptions, Ordering::Relaxed);
        self.unimplemented.fetch_add(w.unimplemented, Ordering::Relaxed);
        self.tlb_misses.fetch_add(w.tlb_misses, Ordering::Relaxed);
        self.tlb_lookups.fetch_add(w.tlb_lookups, Ordering::Relaxed);
        self.jit.add(&w.jit);
        if !w.jit.top.is_empty() {
            self.top.lock().merge(&w.jit.top);
        }
    }

    /// Instructions run so far.
    pub fn retired(&self) -> u64 {
        self.retired.load(Ordering::Relaxed)
    }

    /// Instructions run so far in translated code.
    pub fn jit_retired(&self) -> u64 {
        self.jit.0[0].load(Ordering::Relaxed)
    }

    /// The counters as one line (`x64emu: <what>: N instructions in T ms
    /// (M/s); ...`), T summed over the threads.
    pub fn report(&self, what: impl core::fmt::Display) {
        let n = self.retired.load(Ordering::Relaxed);
        let ns = self.nanos.load(Ordering::Relaxed);
        // Thousandths of a million instructions per second.
        let rate =
            u64::try_from(u128::from(n) * 1_000_000 / u128::from(ns.max(1))).unwrap_or(u64::MAX);
        crate::info!(
            "x64emu: {what}: {n} instructions in {}.{:03} ms ({}.{:03} M/s); {} system calls, {} \
             exceptions (page faults included), {} unimplemented; {} TLB misses in {} lookups",
            ns / 1_000_000,
            ns / 1000 % 1000,
            rate / 1000,
            rate % 1000,
            self.syscalls.load(Ordering::Relaxed),
            self.exceptions.load(Ordering::Relaxed),
            self.unimplemented.load(Ordering::Relaxed),
            self.tlb_misses.load(Ordering::Relaxed),
            self.tlb_lookups.load(Ordering::Relaxed),
        );
        let j = self.jit.load();
        if j.any() {
            #[cfg(not(feature = "web"))]
            jit_line(&what, &j);
            #[cfg(feature = "web")]
            wasm_line(&what, &j, n, ns);
            let top = *self.top.lock();
            if !top.is_empty() {
                crate::info!(
                    "{JIT_LINE}: {what}: run most in the interpreter (by opcode, times run): {}",
                    TopList(&top)
                );
            }
            if j.compared | j.uncompared != 0 {
                crate::info!(
                    "{JIT_LINE}: {what}: {JIT_LINE}=diff: {} blocks compared with the \
                     interpreter, {} diverged, {} not compared",
                    j.compared,
                    j.diverged,
                    j.uncompared,
                );
            }
        }
    }
}

/// The JIT's lines' name: the aarch64 kernel's `x64jit`, the web
/// platform's `x64wasm` (as their command-line options).
#[cfg(not(feature = "web"))]
const JIT_LINE: &str = "x64jit";
#[cfg(feature = "web")]
const JIT_LINE: &str = "x64wasm";

/// The aarch64 kernel's JIT's line.
#[cfg(not(feature = "web"))]
fn jit_line(what: &impl core::fmt::Display, j: &JitWork) {
    // Tenths of a host word per translated guest instruction.
    let per = j.words * 10 / j.translated.max(1);
    crate::info!(
        "x64jit: {what}: {} instructions in translated code, {} in the interpreter for it; {} \
         blocks translated ({} instructions into {} bytes, {}.{} words each), {} entries; {} \
         faults mapped, {} unaligned ({} blocks dropped for them), {} not translated for want of room; {} blocks dropped \
         for writes to their code, {} for mapping changes, {} by NtFlushInstructionCache, {} \
         for a full cache; {} pages left to the interpreter for being written; {} KiB of the \
         cache reused; {} links made, {} undone, {} lookup-table fills; {}.{} instructions per \
         entry; {} chains ended by the budget, {} at an IRQ; 32-bit code: {} instructions in \
         translated code, {} blocks",
        j.retired,
        j.interpreted,
        j.blocks,
        j.translated,
        j.words * 4,
        per / 10,
        per % 10,
        j.entries,
        j.faults,
        j.unaligned,
        j.by_unaligned,
        j.no_room,
        j.by_write,
        j.by_mapping,
        j.by_flush,
        j.by_full,
        j.hot,
        j.reused * 4 / 1024,
        j.links,
        j.unlinked,
        j.fills,
        j.retired / j.entries.max(1),
        j.retired * 10 / j.entries.max(1) % 10,
        j.budget_exits,
        j.irq_exits,
        j.retired32,
        j.blocks32,
    );
}

/// The web platform's translator's line (`web::jit`): what ran where,
/// what was made and compiled, how the modules left, what was dropped.
/// `interpreted` and `ns` are the `x64emu:` line's (the interpreter's
/// instructions, the time of both).
#[cfg(feature = "web")]
fn wasm_line(what: &impl core::fmt::Display, j: &JitWork, interpreted: u64, ns: u64) {
    let all = j.retired + interpreted;
    // Thousandths: of a million instructions per second, of a percent.
    let rate =
        u64::try_from(u128::from(all) * 1_000_000 / u128::from(ns.max(1))).unwrap_or(u64::MAX);
    let share = j.retired * 100_000 / all.max(1);
    let per = j.words * 10 / j.translated.max(1);
    let compile_us = j.compile_ns / 1000;
    let receive_us = j.receive_ns / 1000;
    let arrival_us = j.arrival_ns / 1000 / j.arrived.max(1);
    crate::info!(
        "x64wasm: {what}: {} instructions in translated code ({}.{:03} %), {} in the \
         interpreter, {}.{:03} M/s together; {} modules ({} blocks, {} instructions, {} bytes, \
         {}.{} bytes each), {} compiled on the thread in {}.{:03} ms, {} off it (a compile \
         Worker; {} installed {}.{:03} ms after their hand-off on average; {} waits for \
         arrivals, {}.{:03} ms; {} dropped while compiling; {} instructions interpreted \
         while compiling); {} calls, {}.{} \
         instructions each; exits: {} to a rip without a block, {} to the interpreter, {} for \
         memory ({} TLB fills, {} faults), {} at the budget, {} at a stop; {} not translated \
         for want of room; modules dropped: {} for writes to their code ({} of them changed \
         while they were made), {} for mapping changes, {} by NtFlushInstructionCache, {} for \
         a full cache; {} pages left to the interpreter for being written",
        j.retired,
        share / 1000,
        share % 1000,
        interpreted,
        rate / 1000,
        rate % 1000,
        j.modules,
        j.blocks,
        j.translated,
        j.words,
        per / 10,
        per % 10,
        j.compiles,
        compile_us / 1000,
        compile_us % 1000,
        j.compiles_off,
        j.arrived,
        arrival_us / 1000,
        arrival_us % 1000,
        j.receives,
        receive_us / 1000,
        receive_us % 1000,
        j.stale,
        j.while_compiling,
        j.entries,
        j.retired / j.entries.max(1),
        j.retired * 10 / j.entries.max(1) % 10,
        j.next_exits,
        j.interp_exits,
        j.mem_exits,
        j.fills,
        j.faults,
        j.budget_exits,
        j.irq_exits,
        j.no_room,
        j.by_write,
        j.changed_while_made,
        j.by_mapping,
        j.by_flush,
        j.by_full,
        j.hot,
    );
    if j.ran_blocks != 0 {
        let ran = j.ran_blocks * 1000 / j.blocks.max(1);
        crate::info!(
            "x64wasm: {what}: x64wasm_blocks=on: {} of the {} blocks translated ran ({}.{} %), \
             {}.{} per module of the {} made",
            j.ran_blocks,
            j.blocks,
            ran / 10,
            ran % 10,
            j.ran_blocks / j.modules.max(1),
            j.ran_blocks * 10 / j.modules.max(1) % 10,
            j.modules,
        );
    }
}

/// The run's counters on the host platforms (one program at a time).
/// `GuestSpace::run_translated`'s way into the interpreter: `n`
/// instructions from `cpu`, on the shadow when a log is given.
pub type Interpret<'a> = dyn FnMut(&mut Cpu, u64, Option<&mut StoreLog>) -> Exit + 'a;

/// The stores of the interpreter's shadow run (`x64jit=diff`): what each
/// byte it wrote would hold, in order (a later one wins), none written;
/// by guest address and by the frame's byte (`host`), which is what its
/// loads look up: two mappings of one frame see each other's stores.
pub struct StoreLog {
    pub bytes: alloc::vec::Vec<LoggedByte>,
    /// More than `STORE_LOG_BYTES` (or no memory for them): not compared.
    pub full: bool,
    /// The run read one of the clocks KUSER_SHARED_DATA publishes
    /// (`CLOCK_FIELDS`), which move between the shadow's run and the
    /// translated one: not compared, as there is nothing to compare.
    pub clock: bool,
}

/// KUSER_SHARED_DATA (at 0x7ffe0000 in every process) and its fields the
/// kernel's clock rewrites as time goes (the public layout's
/// KSYSTEM_TIMEs): InterruptTime and SystemTime (0x08-0x1f), TickCount
/// (0x320-0x32b).
const KUSER: u64 = 0x7ffe_0000;
const CLOCK_FIELDS: [(u64, u64); 2] = [(0x08, 0x20), (0x320, 0x32c)];

/// Whether `len` bytes at `addr` touch one of `CLOCK_FIELDS`.
fn reads_clock(addr: u64, len: usize) -> bool {
    let end = addr.saturating_add(len as u64);
    CLOCK_FIELDS.iter().any(|&(from, to)| addr < KUSER + to && end > KUSER + from)
}

#[derive(Clone, Copy, Debug)]
pub struct LoggedByte {
    pub addr: u64,
    host: usize,
    pub value: u8,
}

/// The most bytes a shadow run logs (a block's: 64 instructions).
pub const STORE_LOG_BYTES: usize = 1024;

/// Where `len` bytes of a span (`SpaceBus::span`) are in the frames.
fn host_of(spans: [(usize, usize); 2], k: usize) -> usize {
    let [(a, n), (b, _)] = spans;
    if k < n { a + k } else { b + (k - n) }
}

impl StoreLog {
    /// An empty log with room for `STORE_LOG_BYTES` (else full already).
    pub fn new() -> Self {
        let mut bytes = alloc::vec::Vec::new();
        let full = bytes.try_reserve_exact(STORE_LOG_BYTES).is_err();
        StoreLog { bytes, full, clock: false }
    }

    fn put(&mut self, addr: u64, spans: [(usize, usize); 2], data: &[u8]) {
        for (k, &value) in data.iter().enumerate() {
            if self.bytes.len() == STORE_LOG_BYTES {
                self.full = true;
                return;
            }
            let b =
                LoggedByte { addr: addr.wrapping_add(k as u64), host: host_of(spans, k), value };
            // Within the room reserved by `new`.
            let _ = crate::mm::heap::TryVec::try_push(&mut self.bytes, b);
        }
    }

    fn overlay(&self, spans: [(usize, usize); 2], buf: &mut [u8]) {
        if self.bytes.is_empty() {
            return;
        }
        for (k, b) in buf.iter_mut().enumerate() {
            let host = host_of(spans, k);
            if let Some(e) = self.bytes.iter().rev().find(|e| e.host == host) {
                *b = e.value;
            }
        }
    }
}

impl Default for StoreLog {
    fn default() -> Self {
        Self::new()
    }
}

/// The interpreter's bus as a shadow: reads and permission checks as the
/// space's (faults included), stores only logged, reads seeing them.
struct ShadowBus<'a, 'b, S: GuestSpace> {
    bus: &'a mut SpaceBus<'b, S>,
    log: &'a mut StoreLog,
}

impl<S: GuestSpace> Bus for ShadowBus<'_, '_, S> {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        self.bus.load(addr, buf)?;
        self.log.clock |= reads_clock(addr, buf.len());
        let spans = self.bus.span(addr, buf.len(), Access::Read)?;
        self.log.overlay(spans, buf);
        Ok(())
    }

    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let spans = self.bus.span(addr, data.len(), Access::Write)?;
        self.log.put(addr, spans, data);
        Ok(())
    }

    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        let (n, f) = self.bus.fetch(addr, buf);
        if let Ok(spans) = self.bus.span(addr, n, Access::Fetch) {
            self.log.overlay(spans, &mut buf[..n]);
        }
        (n, f)
    }

    fn cmpxchg(
        &mut self,
        addr: u64,
        size: u8,
        expected: u128,
        new: u128,
    ) -> Result<u128, MemFault> {
        let n = usize::from(size).min(16);
        let spans = self.bus.span(addr, n, Access::Write)?;
        let mut b = [0u8; 16];
        self.load(addr, &mut b[..n])?;
        let old = u128::from_le_bytes(b);
        if old == expected {
            self.log.put(addr, spans, &new.to_le_bytes()[..n]);
        }
        Ok(old)
    }

    fn rdtsc(&mut self) -> u64 {
        self.bus.rdtsc()
    }
}

/// gala-um's lockstep check (`um --interp-check`): one instruction of
/// `cpu` in the interpreter, on the shadow of `space` (its stores logged
/// in `log`, none written), so that what the processor then does with
/// the same instruction can be compared with it. How the instruction
/// ended: with RFLAGS.TF set in `cpu` (the processor single-steps the
/// program), a completed instruction is its single-step trap (#DB).
#[cfg(host_std)]
pub fn shadow_step<S: GuestSpace>(space: &S, cpu: &mut Cpu, log: &mut StoreLog) -> Exit {
    let mut bus = SpaceBus {
        space,
        generation: space.generation(),
        tlb: [EMPTY; TLB_ENTRIES],
        lookups: 0,
        misses: 0,
    };
    let parity = crate::mm::reach::enter();
    let exit = x64emu::run(cpu, &mut Lockstep { shadow: ShadowBus { bus: &mut bus, log } }, 1);
    crate::mm::reach::leave(parity);
    exit
}

/// The shadow bus of a lockstep check: what reads a value that moves
/// between the interpreter's step and the processor's (the time-stamp
/// counter, RDRAND, the clocks of KUSER_SHARED_DATA) marks the log as
/// not comparable (`StoreLog::clock`).
#[cfg(host_std)]
struct Lockstep<'a, 'b, S: GuestSpace> {
    shadow: ShadowBus<'a, 'b, S>,
}

#[cfg(host_std)]
impl<S: GuestSpace> Bus for Lockstep<'_, '_, S> {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        self.shadow.load(addr, buf)
    }
    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        self.shadow.store(addr, data)
    }
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        self.shadow.fetch(addr, buf)
    }
    fn cmpxchg(
        &mut self,
        addr: u64,
        size: u8,
        expected: u128,
        new: u128,
    ) -> Result<u128, MemFault> {
        self.shadow.cmpxchg(addr, size, expected, new)
    }
    fn rdtsc(&mut self) -> u64 {
        self.shadow.log.clock = true;
        0
    }
    fn tsc_aux(&mut self) -> u32 {
        self.shadow.log.clock = true;
        0
    }
    fn rdrand(&mut self) -> Option<u64> {
        self.shadow.log.clock = true;
        None
    }
}

/// Up to 15 bytes of code at `rip` in `space` (fewer before a page the
/// program cannot execute): how many.
#[cfg(host_std)]
pub fn read_code<S: GuestSpace>(space: &S, rip: u64, out: &mut [u8; 15]) -> usize {
    let mut bus = SpaceBus {
        space,
        generation: space.generation(),
        tlb: [EMPTY; TLB_ENTRIES],
        lookups: 0,
        misses: 0,
    };
    let parity = crate::mm::reach::enter();
    let n = bus.fetch(rip, out).0;
    crate::mm::reach::leave(parity);
    n
}

#[cfg(host_std)]
impl StoreLog {
    /// After the processor ran the instruction the log is the
    /// interpreter's shadow of: each logged byte memory does not hold
    /// now, as (address, the interpreter's byte, memory's), at most
    /// `out.len()` of them; how many differ.
    pub fn differing(&self, out: &mut [(u64, u8, u8)]) -> usize {
        let mut n = 0;
        for (k, b) in self.bytes.iter().enumerate() {
            // A later store of the same byte wins.
            if self.bytes[k + 1..].iter().any(|later| later.host == b.host) {
                continue;
            }
            let mut found = [0u8];
            read_host(b.host, &mut found);
            if found[0] != b.value {
                if let Some(slot) = out.get_mut(n) {
                    *slot = (b.addr, b.value, found[0]);
                }
                n += 1;
            }
        }
        n
    }
}

#[cfg(host_std)]
static TOTALS: Counters = Counters::new();

/// Adds to the run's counters (`Host::account`'s default, and the web
/// platform's beside the process's).
#[cfg(host_std)]
pub fn account_run(work: &Work) {
    TOTALS.add(work);
}

/// The run's counters as one line, printed when the program has ended.
#[cfg(host_std)]
pub fn report(image: &str) {
    TOTALS.report(image);
    // The frees that waited for interpreted threads (`mm::reach`): frames
    // still waiting at the end, or many kept, would name a thread counted
    // inside that never left.
    let (deferred, held, kept) = crate::mm::reach::stats();
    if deferred | kept != 0 {
        crate::info!(
            "x64emu: {image}: {deferred} frame frees deferred until no interpreted thread could \
             reach the frame ({held} still waiting, {kept} kept for want of memory)"
        );
    }
}

// ---- memory -----------------------------------------------------------

#[derive(Clone, Copy)]
struct Entry {
    /// The page (u64::MAX: empty).
    page: u64,
    /// Its bytes' address in the HHDM.
    host: usize,
    read: bool,
    write: bool,
    exec: bool,
}

const EMPTY: Entry = Entry { page: u64::MAX, host: 0, read: false, write: false, exec: false };

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
    Fetch,
}

/// The interpreter's view of a process's space.
struct SpaceBus<'a, S: GuestSpace> {
    space: &'a S,
    /// The space's generation the entries were made under.
    generation: u64,
    tlb: [Entry; TLB_ENTRIES],
    lookups: u64,
    misses: u64,
}

impl<S: GuestSpace> SpaceBus<'_, S> {
    /// The host address of `addr`, if the program may access it so.
    fn translate(&mut self, addr: u64, access: Access) -> Result<usize, MemFault> {
        let page = addr & !(PAGE - 1);
        let generation = self.space.generation();
        if generation != self.generation {
            self.tlb = [EMPTY; TLB_ENTRIES];
            self.generation = generation;
        }
        self.lookups += 1;
        let slot = (page / PAGE) as usize % TLB_ENTRIES;
        if self.tlb[slot].page != page {
            self.misses += 1;
            let found = self.space.host_page(page);
            let fault = MemFault {
                addr,
                present: false,
                write: access == Access::Write,
                fetch: access == Access::Fetch,
            };
            let (host, flags) = found.ok_or(fault)?;
            self.tlb[slot] = Entry {
                page,
                host,
                read: flags.user,
                write: flags.user && flags.writable,
                exec: flags.user && flags.executable,
            };
        }
        let e = self.tlb[slot];
        if access == Access::Write && !e.write && e.read && self.space.code_written(page) {
            // The JIT's write protection, gone now (its translations
            // dropped): the page as it is now.
            self.tlb[slot] = EMPTY;
            self.generation = self.space.generation();
            return self.translate(addr, access);
        }
        let allowed = match access {
            Access::Read => e.read,
            Access::Write => e.write,
            Access::Fetch => e.exec,
        };
        if !allowed {
            return Err(MemFault {
                addr,
                present: true,
                write: access == Access::Write,
                fetch: access == Access::Fetch,
            });
        }
        Ok(e.host + (addr & (PAGE - 1)) as usize)
    }

    /// The host addresses of `len` bytes at `addr` (one or two pages),
    /// every page checked before anything is touched.
    fn span(
        &mut self,
        addr: u64,
        len: usize,
        access: Access,
    ) -> Result<[(usize, usize); 2], MemFault> {
        let first = ((PAGE - (addr & (PAGE - 1))) as usize).min(len);
        let a = self.translate(addr, access)?;
        if first == len {
            return Ok([(a, len), (0, 0)]);
        }
        let b = self.translate(addr.wrapping_add(first as u64), access)?;
        Ok([(a, first), (b, len - first)])
    }
}

/// Reads `buf.len()` bytes at host address `at`: one atomic load when it
/// is a naturally aligned 1, 2, 4 or 8 bytes (x86's ordering: acquire),
/// else byte by byte.
fn read_host(at: usize, buf: &mut [u8]) {
    let aligned = at.is_multiple_of(buf.len());
    // SAFETY: `at..at + buf.len()` lies in one frame of the HHDM that the
    // space maps for the program (`translate`); frames are never unmapped
    // from the HHDM, and one unmapped meanwhile is not freed while this
    // thread is inside the interpreter (`mm::reach`). Other threads access
    // it only atomically or byte-wise, as here.
    unsafe {
        match buf.len() {
            8 if aligned => buf.copy_from_slice(
                &AtomicU64::from_ptr(at as *mut u64).load(Ordering::Acquire).to_le_bytes(),
            ),
            4 if aligned => buf.copy_from_slice(
                &AtomicU32::from_ptr(at as *mut u32).load(Ordering::Acquire).to_le_bytes(),
            ),
            2 if aligned => buf.copy_from_slice(
                &AtomicU16::from_ptr(at as *mut u16).load(Ordering::Acquire).to_le_bytes(),
            ),
            _ => {
                for (k, b) in buf.iter_mut().enumerate() {
                    *b = AtomicU8::from_ptr((at + k) as *mut u8).load(Ordering::Relaxed);
                }
            }
        }
    }
}

/// Writes `data` at host address `at` (see `read_host`; release).
fn write_host(at: usize, data: &[u8]) {
    let aligned = at.is_multiple_of(data.len());
    let word = |n: usize| {
        let mut w = [0u8; 8];
        w[..n].copy_from_slice(&data[..n]);
        u64::from_le_bytes(w)
    };
    // SAFETY: as in `read_host`, for a page the program may write.
    unsafe {
        match data.len() {
            8 if aligned => AtomicU64::from_ptr(at as *mut u64).store(word(8), Ordering::Release),
            4 if aligned => {
                AtomicU32::from_ptr(at as *mut u32).store(word(4) as u32, Ordering::Release)
            }
            2 if aligned => {
                AtomicU16::from_ptr(at as *mut u16).store(word(2) as u16, Ordering::Release)
            }
            _ => {
                for (k, &b) in data.iter().enumerate() {
                    AtomicU8::from_ptr((at + k) as *mut u8).store(b, Ordering::Relaxed);
                }
            }
        }
    }
}

/// What makes a split compare-and-exchange (one not naturally aligned,
/// or across two pages) atomic, and a 16-byte one where the host has no
/// 16-byte compare-and-exchange (`cas16`: WebAssembly): one of a few
/// locks chosen by address. Such an access is atomic against the other
/// accesses under the same lock (CMPXCHG16B against CMPXCHG16B), not
/// against the host's own atomic accesses to the same bytes (an aligned
/// LOCK XADD on half of them) nor against plain stores: a named limit.
static STRIPES: [crate::sync::IrqMutex<()>; 16] = [const { crate::sync::IrqMutex::new(()) }; 16];

/// CMPXCHG16B at host address `at` (16-byte aligned, in one frame the
/// program may write) by the host processor's own 16-byte
/// compare-and-exchange: atomic against every other access to those
/// bytes, as the SDM makes a LOCKed instruction (another thread's LOCK
/// XADD on one half, a plain store into it: `user/cas16_test`). The bytes
/// found there. None where the host has no such instruction
/// (WebAssembly, whose atomics stop at 8 bytes): the caller's
/// `STRIPES` then.
#[allow(unreachable_code, unused_variables)]
fn cas16(at: usize, expected: u128, new: u128) -> Option<u128> {
    #[cfg(target_arch = "x86_64")]
    {
        let (lo, hi): (u64, u64);
        // SAFETY: `at` is 16-byte aligned inside one frame of the HHDM that
        // the space maps writable for the program (`translate`), and frames
        // are never unmapped from the HHDM. CMPXCHG16B is on every
        // processor gala-um runs programs on: Windows 11 requires it, and
        // gala-um runs the same programs' own CMPXCHG16B natively. rbx is
        // LLVM's: the new low half is swapped in around the instruction.
        // rdx:rax is what was found either way (unchanged when it was
        // equal and the store was made).
        unsafe {
            core::arch::asm!(
                "xchg {b}, rbx",
                "lock cmpxchg16b xmmword ptr [{p}]",
                "xchg {b}, rbx",
                p = in(reg) at,
                b = inout(reg) new as u64 => _,
                in("rcx") (new >> 64) as u64,
                inout("rax") expected as u64 => lo,
                inout("rdx") (expected >> 64) as u64 => hi,
                options(nostack),
            );
        }
        return Some((u128::from(hi) << 64) | u128::from(lo));
    }
    #[cfg(target_arch = "aarch64")]
    {
        let (lo, hi): (u64, u64);
        // SAFETY: as above (the kernel's HHDM, normal memory). LDAXP/STLXP
        // to the same 16 bytes until the store-exclusive succeeds: a
        // successful pair is single-copy atomic, and any other write to
        // the bytes in between (a translated LDADDAL, a plain STR) fails
        // the STLXP. When the values differ, the bytes read are written
        // back the same way, which is what proves the read was not torn.
        unsafe {
            core::arch::asm!(
                "2:",
                "ldaxp {lo}, {hi}, [{p}]",
                "cmp {lo}, {elo}",
                "ccmp {hi}, {ehi}, #0, eq",
                "b.ne 3f",
                "stlxp {st:w}, {nlo}, {nhi}, [{p}]",
                "cbnz {st:w}, 2b",
                "b 4f",
                "3:",
                "stlxp {st:w}, {lo}, {hi}, [{p}]",
                "cbnz {st:w}, 2b",
                "4:",
                p = in(reg) at,
                elo = in(reg) expected as u64,
                ehi = in(reg) (expected >> 64) as u64,
                nlo = in(reg) new as u64,
                nhi = in(reg) (new >> 64) as u64,
                lo = out(reg) lo,
                hi = out(reg) hi,
                st = out(reg) _,
                options(nostack),
            );
        }
        return Some((u128::from(hi) << 64) | u128::from(lo));
    }
    None
}

impl<S: GuestSpace> Bus for SpaceBus<'_, S> {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        let [(a, n), (b, m)] = self.span(addr, buf.len(), Access::Read)?;
        read_host(a, &mut buf[..n]);
        if m != 0 {
            read_host(b, &mut buf[n..]);
        }
        Ok(())
    }

    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let [(a, n), (b, m)] = self.span(addr, data.len(), Access::Write)?;
        write_host(a, &data[..n]);
        if m != 0 {
            write_host(b, &data[n..]);
        }
        // The space changed while the store was made: the JIT may have
        // write-protected the page and read its code meanwhile, and its
        // translation must not outlive this store. Looking again finds
        // the protection and drops what was translated.
        if self.space.generation() != self.generation {
            self.span(addr, data.len(), Access::Write)?;
        }
        Ok(())
    }

    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        let first = ((PAGE - (addr & (PAGE - 1))) as usize).min(buf.len());
        match self.translate(addr, Access::Fetch) {
            Ok(a) => code_fetch::read(a, &mut buf[..first]),
            Err(f) => return (0, Some(f)),
        }
        if first == buf.len() {
            return (first, None);
        }
        match self.translate(addr.wrapping_add(first as u64), Access::Fetch) {
            Ok(b) => {
                code_fetch::read(b, &mut buf[first..]);
                (buf.len(), None)
            }
            Err(f) => (first, Some(f)),
        }
    }

    /// A full barrier: the interpreter's loads (acquire) may be made
    /// ahead of its earlier stores (release) to other addresses, which
    /// MFENCE forbids.
    fn fence(&mut self) {
        core::sync::atomic::fence(Ordering::SeqCst);
    }

    fn cmpxchg(
        &mut self,
        addr: u64,
        size: u8,
        expected: u128,
        new: u128,
    ) -> Result<u128, MemFault> {
        let len = usize::from(size);
        let [(a, n), (b, m)] = self.span(addr, len, Access::Write)?;
        if m == 0 && a.is_multiple_of(len) && len <= 8 {
            let (e, w) = (expected as u64, new as u64);
            // SAFETY: as in `read_host`: an aligned value inside one frame
            // the program may write.
            let found = unsafe {
                match len {
                    1 => u64::from(
                        match AtomicU8::from_ptr(a as *mut u8).compare_exchange(
                            e as u8,
                            w as u8,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(v) | Err(v) => v,
                        },
                    ),
                    2 => u64::from(
                        match AtomicU16::from_ptr(a as *mut u16).compare_exchange(
                            e as u16,
                            w as u16,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(v) | Err(v) => v,
                        },
                    ),
                    4 => u64::from(
                        match AtomicU32::from_ptr(a as *mut u32).compare_exchange(
                            e as u32,
                            w as u32,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(v) | Err(v) => v,
                        },
                    ),
                    _ => match AtomicU64::from_ptr(a as *mut u64).compare_exchange(
                        e,
                        w,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    ) {
                        Ok(v) | Err(v) => v,
                    },
                }
            };
            return Ok(u128::from(found));
        }
        if m == 0
            && len == 16
            && let Some(found) = cas16(a, expected, new)
        {
            return Ok(found);
        }
        let _stripe = STRIPES[(addr / 16) as usize % STRIPES.len()].lock();
        let mut old = [0u8; 16];
        read_host(a, &mut old[..n]);
        if m != 0 {
            read_host(b, &mut old[n..len]);
        }
        let found = u128::from_le_bytes(old);
        if found == expected {
            let bytes = new.to_le_bytes();
            write_host(a, &bytes[..n]);
            if m != 0 {
                write_host(b, &bytes[n..len]);
            }
        }
        Ok(found)
    }

    fn rdtsc(&mut self) -> u64 {
        // The web platform has no cycle counter: its monotonic clock in
        // nanoseconds (a 1 GHz time-stamp counter).
        #[cfg(feature = "web")]
        return crate::web::threads::raw_ns();
        #[cfg(not(feature = "web"))]
        crate::arch::cpu::cycles()
    }

    fn tsc_aux(&mut self) -> u32 {
        crate::nt::platform::current_cpu()
    }

    /// The NT layer's entropy (recorded and replayed, the simulation's
    /// seed), as GalaRandom's; None (CF=0) before it is seeded.
    fn rdrand(&mut self) -> Option<u64> {
        let mut b = [0u8; 8];
        crate::nt::platform::fill_entropy(&mut b).then(|| u64::from_le_bytes(b))
    }
}

// ---- the thread's loop --------------------------------------------------

fn load_regs<H: Host>(cpu: &mut Cpu, regs: &UserRegs) {
    cpu.gpr = *regs.gprs();
    cpu.rip = regs.ip();
    cpu.set_rflags((regs.flags() & x64emu::flags::USER_WRITABLE) | x64emu::flags::IF);
    let mut fx = [0u8; LEGACY_SIZE];
    H::load_fx(&mut fx);
    cpu.fxrstor(&fx);
}

fn save_regs<H: Host>(cpu: &Cpu) -> UserRegs {
    let mut fx = [0u8; LEGACY_SIZE];
    cpu.fxsave(&mut fx);
    H::store_fx(&fx);
    H::running_at(None);
    UserRegs::new(cpu.gpr, cpu.rip, cpu.rflags())
}

/// Runs the thread's program code from `regs` (its TEB at `gs_base`) in
/// the interpreter, for ever: the thread ends inside a system call.
///
/// A WOW64 thread starts in 64-bit code (wow64.dll), which enters 32-bit
/// code by a far transfer (`Cpu::cs`, kept here as the processor keeps CS
/// across the NT layer's work: a system call or exception that changes the
/// registers leaves the mode, but for an exception the NT layer hands to
/// 64-bit code). The JIT translates 32-bit code where it says so
/// (`GuestSpace::translates_compat`: the aarch64 kernel's); else the
/// interpreter runs it (ARCHITECTURE "x86 programs on ARM64").
pub fn run<S: GuestSpace, H: Host>(space: &S, regs: &UserRegs, gs_base: u64) -> ! {
    let mut cpu = Cpu { gs_base, fs_base: H::fs_base(), ..Cpu::default() };
    load_regs::<H>(&mut cpu, regs);
    resume::<S, H>(space, cpu)
}

/// Goes on running the thread's program code from `cpu`, as `run` does:
/// the state `Host::boundary` kept when it moved the thread to another
/// host thread (the web platform's Workers as CPUs), or `run`'s start.
pub fn resume<S: GuestSpace, H: Host>(space: &S, mut cpu: Cpu) -> ! {
    let mut bus = SpaceBus {
        space,
        generation: space.generation(),
        tlb: [EMPTY; TLB_ENTRIES],
        lookups: 0,
        misses: 0,
    };
    let mut counted = cpu.stats;
    // The instruction this thread reported last as unimplemented (a
    // repeat is not warned about again).
    let mut last_gap = 0;
    // Instructions since the thread last passed through the user-return
    // hook: a run ended by a far transfer (`Exit::Budget` with the mode
    // changed) goes on without it unless a budget's worth has run.
    let mut since_hook = 0;
    loop {
        H::boundary(&cpu);
        H::running_at(Some(cpu.rip));
        let started = crate::nt::platform::monotonic_ns();
        let mut jit = JitWork::default();
        let mode = cpu.cs;
        // Inside the interpreter from here to its exit: no frame this
        // thread may still be accessing is freed meanwhile (`mm::reach`).
        let parity = crate::mm::reach::enter();
        let translated = if cpu.compat() && !space.translates_compat() {
            None
        } else {
            space.run_translated(&mut cpu, H::BUDGET, &mut jit, &mut |c, n, log| match log {
                None => x64emu::run(c, &mut bus, n),
                Some(log) => x64emu::run(c, &mut ShadowBus { bus: &mut bus, log }, n),
            })
        };
        let exit = match translated {
            Some(exit) => exit,
            None => x64emu::run(&mut cpu, &mut bus, H::BUDGET),
        };
        crate::mm::reach::leave(parity);
        let s = cpu.stats;
        H::account(&Work {
            retired: s.retired - counted.retired,
            nanos: crate::nt::platform::monotonic_ns().saturating_sub(started),
            syscalls: s.syscalls - counted.syscalls,
            exceptions: s.exceptions - counted.exceptions,
            unimplemented: s.unimplemented - counted.unimplemented,
            tlb_misses: core::mem::take(&mut bus.misses),
            tlb_lookups: core::mem::take(&mut bus.lookups),
            jit,
        });
        since_hook += s.retired - counted.retired + jit.retired;
        counted = s;
        let cs = cpu.cs;
        let next = match exit {
            Exit::Budget => {
                if cs != mode && since_hook < H::BUDGET {
                    continue;
                }
                if !H::take_interrupt() {
                    continue;
                }
                H::interrupted_in(&save_regs::<H>(&cpu), cs)
            }
            Exit::Syscall => H::syscall(&save_regs::<H>(&cpu), cpu.gpr[x64emu::cpu::RAX]),
            Exit::Exception { vector, error, cr2 } => {
                let (regs, cs) =
                    H::exception_in(&save_regs::<H>(&cpu), cs, u64::from(vector), error, cr2);
                set_mode(&mut cpu, cs);
                regs
            }
            Exit::Unimplemented { bytes, len } => {
                report_gap(&cpu, &bytes, len, &mut last_gap);
                let (regs, cs) =
                    H::exception_in(&save_regs::<H>(&cpu), cs, u64::from(x64emu::cpu::UD), 0, None);
                set_mode(&mut cpu, cs);
                regs
            }
        };
        since_hook = 0;
        (cpu.fs_base, cpu.gs_base) = H::user_bases(cpu.fs_base, cpu.gs_base);
        load_regs::<H>(&mut cpu, &next);
    }
}

/// The code segment the NT layer gave the thread after an exception (the
/// trap frame's CS): 32-bit code (0x23) or 64-bit (anything else, which
/// the NT layer never sets for user mode).
fn set_mode(cpu: &mut Cpu, cs: u16) {
    cpu.cs = if cs == x64emu::cpu::CS32 { x64emu::cpu::CS32 } else { x64emu::cpu::CS64 };
}

/// The ledger's name of an instruction: `who` ("x64emu", "x64jit") and
/// its mandatory prefix, map and opcode bytes, with ModRM.reg as "/n"
/// (its group's operation), e.g. `x64emu 66 0f 38 00 /3`.
#[cfg(feature = "web")]
pub(crate) fn insn_name(who: &str, bytes: &[u8; 15], len: u8, out: &mut [u8; 40]) -> usize {
    insn_name_in(who, bytes, len, false, out)
}

/// `insn_name` of an instruction of 32-bit code (`m32`) or 64-bit code.
pub(crate) fn insn_name_in(
    who: &str,
    bytes: &[u8; 15],
    len: u8,
    m32: bool,
    out: &mut [u8; 40],
) -> usize {
    use core::fmt::Write;
    let mut w = Buf { out, len: 0 };
    let _ = w.write_str(who);
    match x64emu::decode::decode_in(&bytes[..usize::from(len.max(1))], m32) {
        Ok(i) => {
            let mandatory = if i.rep != 0 {
                Some(i.rep)
            } else if i.pfx & x64emu::decode::OPSIZE != 0 {
                Some(0x66)
            } else {
                None
            };
            if let Some(p) = mandatory {
                let _ = write!(w, " {p:02x}");
            }
            let map: &[u8] = match i.map {
                x64emu::decode::Map::Primary => &[],
                x64emu::decode::Map::M0F => &[0x0f],
                x64emu::decode::Map::M0F38 => &[0x0f, 0x38],
                x64emu::decode::Map::M0F3A => &[0x0f, 0x3a],
                x64emu::decode::Map::Vex => b"\xc4",
            };
            for b in map {
                let _ = write!(w, " {b:02x}");
            }
            let _ = write!(w, " {:02x}", i.op);
            if i.has_modrm {
                let _ = write!(w, " /{}", i.ext());
            }
        }
        Err(_) => {
            for b in &bytes[..4] {
                let _ = write!(w, " {b:02x}");
            }
        }
    }
    w.len
}

/// An instruction the interpreter lacks: a ledger row (counted per
/// opcode), and on its first hit in a row a warning with where it is,
/// its bytes and the branches that led there. #UD follows.
fn report_gap(cpu: &Cpu, bytes: &[u8; 15], len: u8, last_gap: &mut u64) {
    let mut name = [0u8; 40];
    let n = insn_name_in("x64emu", bytes, len, cpu.compat(), &mut name);
    crate::nt::ledger::record_user(&name[..n], "not implemented", cpu.rip);
    let key = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    if core::mem::replace(last_gap, key) == key {
        return;
    }
    let shown = usize::from(len.max(1)).min(15);
    let process = crate::nt::process::current();
    let at = process.as_ref().map(|p| crate::nt::crashreport::At::of(p, cpu.rip));
    crate::warn!(
        "x64emu: unimplemented instruction {} ({}) at {} in {}; came by {}; #UD delivered",
        Hex(&bytes[..shown]),
        core::str::from_utf8(&name[..n]).unwrap_or("?"),
        Rip(cpu.rip, at),
        process.as_ref().map_or("?", |p| p.name),
        Branches(cpu),
    );
}

/// Text into a fixed buffer (what does not fit is dropped).
struct Buf<'a> {
    out: &'a mut [u8; 40],
    len: usize,
}

impl core::fmt::Write for Buf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.out.len() - self.len);
        self.out[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

struct Hex<'a>(&'a [u8]);

impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (k, b) in self.0.iter().enumerate() {
            if k > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

struct Rip(u64, Option<crate::nt::crashreport::At>);

impl core::fmt::Display for Rip {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.1 {
            Some(at) => write!(f, "{at}"),
            None => write!(f, "{:#x}", self.0),
        }
    }
}

/// The last branch targets, oldest first (zeros: none yet).
struct Branches<'a>(&'a Cpu);

impl core::fmt::Display for Branches<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut first = true;
        for t in self.0.recent_branches().filter(|&t| t != 0) {
            if !first {
                f.write_str(" ")?;
            }
            write!(f, "{t:#x}")?;
            first = false;
        }
        if first {
            f.write_str("no branch yet")?;
        }
        Ok(())
    }
}

// ---- the platforms' address spaces ---------------------------------------

#[cfg(host_std)]
impl<M: crate::arch::soft_space::Mirror> GuestSpace for crate::arch::soft_space::SpaceLock<M> {
    fn generation(&self) -> u64 {
        crate::arch::soft_space::SpaceLock::generation(self)
    }

    fn host_page(&self, page: u64) -> Option<(usize, PageFlags)> {
        self.lock().host_page(page)
    }

    /// The web platform's guard of translated code (`SoftSpace::guard_code`).
    #[cfg(feature = "web")]
    fn code_written(&self, page: u64) -> bool {
        self.lock().unguard_code(page)
    }

    /// The web platform's translator to WebAssembly (`web::jit`).
    #[cfg(feature = "web")]
    fn run_translated(
        &self,
        cpu: &mut Cpu,
        budget: u64,
        work: &mut JitWork,
        interpret: &mut Interpret<'_>,
    ) -> Option<Exit> {
        crate::web::jit::run(self, cpu, budget, work, interpret)
    }
}

#[cfg(metal)]
impl GuestSpace for crate::arch::user_space::SpaceLock {
    fn generation(&self) -> u64 {
        crate::arch::user_space::SpaceLock::generation(self)
    }

    fn host_page(&self, page: u64) -> Option<(usize, PageFlags)> {
        self.lock().host_page(page)
    }

    fn code_written(&self, page: u64) -> bool {
        self.lock().unguard_code(page)
    }

    fn run_translated(
        &self,
        cpu: &mut Cpu,
        budget: u64,
        work: &mut JitWork,
        interpret: &mut Interpret<'_>,
    ) -> Option<Exit> {
        crate::arch::jit::run(self, cpu, budget, work, interpret)
    }

    fn translates_compat(&self) -> bool {
        true
    }
}
