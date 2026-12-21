//! `um --interp-check`: the x86-64 interpreter checked against the
//! processor in lockstep (ARCHITECTURE "The x86-64 interpreter"). The
//! program runs natively, single-stepped (RFLAGS.TF), with the
//! interpreter's CPUID profile (`--interp-cpuid`). At each step's trap the
//! interpreter runs the next instruction on a shadow of the program's
//! memory (`x64_interp::shadow_step`: stores logged, none written); at the
//! next trap what the processor did is compared with it: the general
//! registers, rip, the status flags, the SSE and x87 registers and every
//! byte the interpreter would have stored. A difference is a warn line
//! (`interp-check: ...`) naming the instruction, its module and offset and
//! each value that differs; the run's totals close it
//! (`interp-check: N instructions compared, ...`).
//!
//! A REP string instruction, which the processor single-steps an
//! iteration at a time, is compared once the processor has left it.
//!
//! Not compared (counted as such): an instruction that ends in a system
//! call or an exception, one whose result is the host's and not the
//! profile's processor's (`platform_differs`: segment selectors, TZCNT
//! and LZCNT), one that reads a value that moves between the
//! two runs of it (RDTSC, RDRAND, KUSER_SHARED_DATA's clocks), one whose
//! stores overflow the log, and any step another signal came between
//! (the thread's state then changed by gala, not by the instruction).
//! Another thread can change memory between the two runs too: a
//! difference in a location threads share may be that.

use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use x64emu::{Cpu, Exit};

use crate::arch::x64_frames::xstate::LEGACY_SIZE;
use crate::arch::x64_interp::StoreLog;

static ON: AtomicBool = AtomicBool::new(false);
/// `--interp-check=<n>`: stepping starts after the program's nth system
/// call (all threads counted); 0 steps from the first instruction.
static FROM: AtomicU64 = AtomicU64::new(0);
/// `--interp-check-thread=<tid>`: only the NT thread `tid` is stepped
/// (0: every thread).
static THREAD: AtomicU64 = AtomicU64::new(0);
/// System calls the program has made so far.
static CALLS: AtomicU64 = AtomicU64::new(0);
static COMPARED: AtomicU64 = AtomicU64::new(0);
static DIFFERED: AtomicU64 = AtomicU64::new(0);
static SKIPPED: AtomicU64 = AtomicU64::new(0);
/// Differences reported so far (the warn lines stop at `MOST_REPORTED`).
static REPORTED: AtomicU64 = AtomicU64::new(0);
const MOST_REPORTED: u64 = 64;

/// RFLAGS bits compared: the status flags and DF.
const COMPARED_FLAGS: u64 = 0xcd5;

/// Whether the instruction `code` gives on this host what it cannot give
/// on the profile's processor, so that the two differ by the platform
/// and not by the interpreter: a read of a segment selector (MOV from a
/// segment register, PUSH FS/GS; gala-um's threads have Linux's
/// selectors, the interpreter Windows' 0x2b and 0x53), and TZCNT and
/// LZCNT (F3 0F BC/BD), which a processor without BMI1 and LZCNT (the
/// profile's) runs as BSF and BSR.
fn platform_differs(code: &[u8]) -> bool {
    use x64emu::decode::Map::{M0F, Primary};
    match x64emu::decode::decode_in(code, false) {
        Ok(i) => matches!(
            (i.map, i.op, i.rep),
            (Primary, 0x8c, _) | (M0F, 0xa0 | 0xa8, _) | (M0F, 0xbc | 0xbd, 0xf3)
        ),
        Err(_) => false,
    }
}

/// The interpreter's run of the instruction the processor runs next.
struct Predicted {
    /// Where the instruction is, and its bytes as fetched.
    rip: u64,
    cpu: Cpu,
    log: StoreLog,
}

std::thread_local! {
    static PREDICTED: RefCell<Option<Predicted>> = const { RefCell::new(None) };
    /// The signal being handled is a step's trap (`step` ran).
    static STEPPED: Cell<bool> = const { Cell::new(false) };
}

pub fn set_on(on: bool) {
    ON.store(on, Ordering::Relaxed);
}

pub fn on() -> bool {
    ON.load(Ordering::Relaxed)
}

/// `--interp-check=<n>`: the system call stepping starts after.
pub fn set_from(n: u64) {
    FROM.store(n, Ordering::Relaxed);
}

/// `--interp-check-thread=<tid>`: the one NT thread stepped.
pub fn set_thread(tid: u64) {
    THREAD.store(tid, Ordering::Relaxed);
}

/// Whether this thread's program code runs single-stepped now: the check
/// is on, the program has made the system calls `--interp-check=<n>`
/// waits for, and this is the thread `--interp-check-thread` names (if
/// it names one). A thread starts stepping when it next returns to
/// program code (from a system call or a signal).
pub fn stepping() -> bool {
    if !on() || CALLS.load(Ordering::Relaxed) < FROM.load(Ordering::Relaxed) {
        return false;
    }
    match THREAD.load(Ordering::Relaxed) {
        0 => true,
        tid => crate::nt::thread::current_id() == Some(tid),
    }
}

/// A system call from program code; the one stepping starts after is
/// logged with its number.
pub fn system_call(number: u64) {
    if !on() {
        return;
    }
    let calls = CALLS.fetch_add(1, Ordering::Relaxed) + 1;
    let from = FROM.load(Ordering::Relaxed);
    if from != 0 && calls == from {
        crate::info!(
            "interp-check: stepping from here: system call {calls} ({number:#x}, thread {})",
            super::threads::current()
        );
    }
}

/// The start of a signal handler on this thread.
pub fn handler_started() {
    STEPPED.with(|s| s.set(false));
}

/// The end of a signal handler: unless it was a step's trap, the thread's
/// state may have been changed by gala (a system call, an exception, a
/// suspension), so the prediction no longer applies.
pub fn handler_ended() {
    if on() && !STEPPED.with(Cell::get) {
        PREDICTED.with(|p| p.borrow_mut().take());
    }
}

/// The ucontext's FXSAVE image (the signal frame's x87/SSE state).
fn fx_of(uc: &libc::ucontext_t) -> Option<[u8; LEGACY_SIZE]> {
    let fp = uc.uc_mcontext.fpregs;
    if fp.is_null() {
        return None;
    }
    let mut fx = [0u8; LEGACY_SIZE];
    // SAFETY: the kernel's signal frame holds an FXSAVE-format area (at
    // least 512 bytes) at `fpregs`.
    unsafe { core::ptr::copy_nonoverlapping(fp.cast::<u8>(), fx.as_mut_ptr(), LEGACY_SIZE) };
    Some(fx)
}

/// The registers in `uc` as the interpreter's processor.
fn cpu_of(uc: &libc::ucontext_t, gs_base: u64) -> Option<Cpu> {
    use libc::*;
    let gr = &uc.uc_mcontext.gregs;
    let order = [
        REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI, REG_R8, REG_R9,
        REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15,
    ];
    let mut cpu = Cpu { gs_base, ..Cpu::default() };
    cpu.gpr = order.map(|r| gr[r as usize] as u64);
    cpu.rip = gr[REG_RIP as usize] as u64;
    let flags = gr[REG_EFL as usize] as u64;
    cpu.set_rflags((flags & x64emu::flags::USER_WRITABLE) | x64emu::flags::IF);
    cpu.fxrstor(&fx_of(uc)?);
    Some(cpu)
}

/// A step's trap (SIGTRAP after one instruction of program code): the
/// last prediction compared, the next made. TF stays set.
pub fn step(uc: &mut libc::ucontext_t, gs_base: u64) {
    STEPPED.with(|s| s.set(true));
    if let Some(p) = PREDICTED.with(|p| p.borrow_mut().take()) {
        let at = uc.uc_mcontext.gregs[libc::REG_RIP as usize] as u64;
        // A REP string instruction traps after each iteration, still at
        // its own address; the interpreter's step ran all of them, so the
        // prediction waits for the processor to finish.
        if at == p.rip && p.cpu.rip != p.rip {
            PREDICTED.with(|slot| *slot.borrow_mut() = Some(p));
            return;
        }
        compare(&p, uc, gs_base);
    }
    let Some(mut cpu) = cpu_of(uc, gs_base) else {
        SKIPPED.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let rip = cpu.rip;
    let mut code = [0u8; 15];
    let shown =
        super::entry::with_space(|space| crate::arch::x64_interp::read_code(space, rip, &mut code))
            .unwrap_or(0);
    if platform_differs(&code[..shown]) {
        SKIPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let mut log = StoreLog::new();
    let exit = super::entry::with_space(|space| {
        crate::arch::x64_interp::shadow_step(space, &mut cpu, &mut log)
    });
    // With TF set the interpreter ends a completed instruction in its
    // single-step trap; Budget if the instruction cleared TF (POPF).
    let completed =
        matches!(exit, Some(Exit::Exception { vector: x64emu::cpu::DB, .. }) | Some(Exit::Budget));
    if completed && !log.clock && !log.full {
        PREDICTED.with(|p| *p.borrow_mut() = Some(Predicted { rip, cpu, log }));
    } else {
        SKIPPED.fetch_add(1, Ordering::Relaxed);
    }
}

/// What the processor did (`uc`, after the instruction) against the
/// interpreter's prediction.
fn compare(p: &Predicted, uc: &libc::ucontext_t, gs_base: u64) {
    let Some(actual) = cpu_of(uc, gs_base) else {
        SKIPPED.fetch_add(1, Ordering::Relaxed);
        return;
    };
    COMPARED.fetch_add(1, Ordering::Relaxed);
    let mut diffs = alloc::string::String::new();
    use core::fmt::Write;
    const NAMES: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    for (k, name) in NAMES.iter().enumerate() {
        if p.cpu.gpr[k] != actual.gpr[k] {
            let _ = write!(
                diffs,
                "; {name} interpreter {:#x} processor {:#x}",
                p.cpu.gpr[k], actual.gpr[k]
            );
        }
    }
    if p.cpu.rip != actual.rip {
        let _ = write!(diffs, "; rip interpreter {:#x} processor {:#x}", p.cpu.rip, actual.rip);
    }
    let mut code = [0u8; 15];
    let shown = super::entry::with_space(|space| {
        crate::arch::x64_interp::read_code(space, p.rip, &mut code)
    })
    .unwrap_or(0);
    let undefined = x64emu::decode::decode_in(&code[..shown], false)
        .map_or(0, |i| x64emu::flags::undefined_after(&i));
    let flags = COMPARED_FLAGS & !undefined;
    let (pf, af) = (p.cpu.rflags() & flags, actual.rflags() & flags);
    if pf != af {
        let _ = write!(diffs, "; rflags interpreter {pf:#x} processor {af:#x}");
    }
    let mut want = [0u8; LEGACY_SIZE];
    let mut have = [0u8; LEGACY_SIZE];
    p.cpu.fxsave(&mut want);
    actual.fxsave(&mut have);
    // FXSAVE: FCW (0), FSW (2), MXCSR (24), ST0-7 (32, 16 bytes each, 10
    // used), XMM0-15 (160, 16 each).
    let fields = [("fcw", 0, 2), ("fsw", 2, 2), ("mxcsr", 24, 4)];
    for (name, at, len) in fields {
        if want[at..at + len] != have[at..at + len] {
            let _ = write!(
                diffs,
                "; {name} interpreter {:02x?} processor {:02x?}",
                &want[at..at + len],
                &have[at..at + len]
            );
        }
    }
    for r in 0..8 {
        let at = 32 + 16 * r;
        if want[at..at + 10] != have[at..at + 10] {
            let _ = write!(
                diffs,
                "; st{r} interpreter {:02x?} processor {:02x?}",
                &want[at..at + 10],
                &have[at..at + 10]
            );
        }
    }
    for r in 0..16 {
        let at = 160 + 16 * r;
        if want[at..at + 16] != have[at..at + 16] {
            let _ = write!(
                diffs,
                "; xmm{r} interpreter {:02x?} processor {:02x?}",
                &want[at..at + 16],
                &have[at..at + 16]
            );
        }
    }
    let mut bytes = [(0u64, 0u8, 0u8); 8];
    let n = p.log.differing(&mut bytes);
    for &(addr, w, h) in &bytes[..n.min(bytes.len())] {
        let _ = write!(diffs, "; [{addr:#x}] interpreter {w:#04x} processor {h:#04x}");
    }
    if n > bytes.len() {
        let _ = write!(diffs, "; {} more bytes", n - bytes.len());
    }
    if diffs.is_empty() {
        return;
    }
    DIFFERED.fetch_add(1, Ordering::Relaxed);
    if REPORTED.fetch_add(1, Ordering::Relaxed) >= MOST_REPORTED {
        return;
    }
    let process = crate::nt::process::current();
    let at = process.as_ref().map(|pr| crate::nt::crashreport::At::of(pr, p.rip));
    crate::warn!(
        "interp-check: {:02x?} at {:#x}{} differs (thread {}){diffs}",
        &code[..shown],
        p.rip,
        at.map_or(alloc::string::String::new(), |a| alloc::format!(" ({a})")),
        super::threads::current(),
    );
}

/// The run's totals, when the program has ended.
pub fn report() {
    if !on() {
        return;
    }
    crate::info!(
        "interp-check: {} instructions compared, {} differed ({} reported), {} not compared, \
         {} system calls (stepping from {}, thread {})",
        COMPARED.load(Ordering::Relaxed),
        DIFFERED.load(Ordering::Relaxed),
        REPORTED.load(Ordering::Relaxed).min(MOST_REPORTED),
        SKIPPED.load(Ordering::Relaxed),
        CALLS.load(Ordering::Relaxed),
        FROM.load(Ordering::Relaxed),
        match THREAD.load(Ordering::Relaxed) {
            0 => alloc::string::String::from("all"),
            tid => alloc::format!("tid {tid}"),
        },
    );
}
