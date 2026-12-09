//! x64 programs on ARM64 (ROADMAP XT step 1; ARCHITECTURE "x64 programs
//! on ARM64"): a thread of an x64 process runs its program's code in the
//! x86-64 interpreter (`arch::x64_interp`), in the kernel at EL1 on the
//! thread's own kernel stack, never at EL0. Its memory is reached through
//! the process's address space in software (`UserSpace::host_page`, the
//! frames through the HHDM, a software TLB checked against the space's
//! generation), so the processor's own translation, PAN and unprivileged
//! accesses play no part, and a missing or forbidden page is the
//! interpreter's page fault, handed to the NT layer as an x64 exception.
//!
//! Between the interpreter and the NT layer, whose platform types are
//! aarch64's, an x64 thread's registers are carried in aarch64's
//! (`to_carrier`, `from_carrier`): x0-x15 hold rax..r15 in CONTEXT order,
//! sp is rsp, pc is rip and pstate is rflags, so the neutral accessors
//! (instruction and stack pointer, a system call's result, the flags) mean
//! what they say; only the NT layer's x64 ABI (`nt::abi`, which chooses
//! it per process) reads the rest. Its x87/SSE state (an FXSAVE image) is
//! kept in the thread's V0-V31 while it is out of the interpreter: the
//! kernel is soft-float, so those registers are the thread's alone, the
//! context switch saves them, and the NT layer's `xsave`/`xrstor` and a
//! suspended thread's parked state carry it as they do an ARM64 thread's.
//!
//! A WOW64 process (32-bit x86 code) is an x64 process here too: its
//! 64-bit side, gala's wow64.dll, is x64 code, and its 32-bit code runs in
//! the interpreter's compatibility mode (ARCHITECTURE "x86 programs on
//! ARM64"). The thread's code segment stays in the interpreter
//! (`x64emu::Cpu::cs`) as the processor keeps CS; an exception in 32-bit
//! code reaches the NT layer with CS 0x23 in its trap frame, and the user
//! return hook is told so (a thread suspended there is parked as one in
//! compatibility mode). Its FS base is the TEB32 (`sched::set_teb32`,
//! `percpu::load_teb32`).
//!
//! The interpreter runs with interrupts on, so the tick preempts it as any
//! kernel code; between budgets (`BUDGET` instructions) it passes through
//! the user-return hook (APCs, suspension, termination), as an ARM64
//! thread does at its ticks.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use super::smp::MAX_CPUS;
use super::syscall::{SyscallFrame, UserRegs};
use super::xstate::{self, XState};
use crate::arch::user_space::SpaceLock;
use crate::arch::x64_frames::xstate::LEGACY_SIZE;
use crate::arch::x64_frames::{self, TrapFrame as X64Trap, UserRegs as X64Regs};
use crate::arch::x64_interp::{self, Host, Work};
use crate::personality::Personality;

/// An x64 thread's registers carried in aarch64's (the module's comment).
pub fn to_carrier(r: &X64Regs) -> UserRegs {
    let mut w = [0u64; UserRegs::WORDS];
    w[..16].copy_from_slice(r.gprs());
    (w[31], w[32], w[33]) = (r.sp(), r.ip(), r.flags());
    UserRegs::from_words(&w)
}

/// The x64 registers `to_carrier` carried (rsp from sp, which the
/// neutral code may have moved).
pub fn from_carrier(c: &UserRegs) -> X64Regs {
    let w = c.to_words();
    let mut gpr = [0u64; 16];
    gpr.copy_from_slice(&w[..16]);
    gpr[x64_frames::Gpr::Rsp as usize] = w[31];
    X64Regs::new(gpr, w[32], w[33])
}

/// An x64 thread's x87/SSE state carried in aarch64's: the FXSAVE image
/// as V0-V31.
pub fn xstate_to_carrier(state: &x64_frames::xstate::XState) -> XState {
    XState::from_legacy(state.legacy())
}

/// The x87/SSE state `xstate_to_carrier` carried.
pub fn xstate_from_carrier(state: &XState) -> x64_frames::xstate::XState {
    x64_frames::xstate::XState::from_legacy(state.legacy())
}

/// What handles an exception of an x64 thread (the NT layer's, over
/// x86-64's trap frame), as a function's address (0: none).
static EXCEPTION_HANDLER: AtomicUsize = AtomicUsize::new(0);
/// Where the interpreter's work is counted (the NT layer's: the
/// process's `x64emu:` line), as a function's address (0: nowhere).
static ACCOUNT: AtomicUsize = AtomicUsize::new(0);

pub type ExceptionHandler = fn(&mut X64Trap, Option<u64>);
pub type Account = fn(&Work);

pub fn set_exception_handler(handler: ExceptionHandler) {
    EXCEPTION_HANDLER.store(handler as usize, Ordering::Release);
}

pub fn set_account(account: Account) {
    ACCOUNT.store(account as usize, Ordering::Release);
}

/// Per CPU: the thread interpreting there (its id + 1; 0: none) and the
/// rip its current budget started at, for the tick (the watchdog counts
/// it as user mode, the state dump shows where it is: `interpreted`).
static RUNNING: [(AtomicU64, AtomicU64); MAX_CPUS] =
    [const { (AtomicU64::new(0), AtomicU64::new(0)) }; MAX_CPUS];

/// The x64 program code the current thread of this CPU is running in the
/// interpreter, if it is: the rip its current budget started at. A slot
/// another thread left (it was preempted in the interpreter and this CPU
/// runs another one now) is not this thread's.
pub fn interpreted() -> Option<u64> {
    let (thread, rip) = RUNNING.get(super::percpu::cpu_index() as usize)?;
    // Empty until a thread has interpreted here (the tick asks from the
    // first one on, before the scheduler exists).
    let there = thread.load(Ordering::Relaxed);
    if there == 0 {
        return None;
    }
    let me = crate::sched::current().as_usize() as u64 + 1;
    (there == me).then(|| rip.load(Ordering::Relaxed))
}

/// The current thread enters the translated block at `rip` (`jit::run`):
/// `interpreted` reports it.
pub(super) fn running_block(rip: u64) {
    if let Some((_, at)) = RUNNING.get(super::percpu::cpu_index() as usize) {
        at.store(rip, Ordering::Relaxed);
    }
}

/// Enters the current thread's x64 program code at `regs` (carried, its
/// TEB the thread's user GS base): the interpreter runs it from now on.
pub fn enter(regs: &UserRegs) -> ! {
    let Some(shared) = crate::sched::current_user_space() else {
        panic!("x64: thread {} has no address space", crate::sched::current())
    };
    // The interpreter borrows the space from the thread's scheduler
    // record, not from a reference of its own: a thread ends inside a
    // system call, so this frame is never unwound, and a reference held
    // here would keep the space (its frames and page tables) for ever.
    let at: *const SpaceLock = &*shared;
    drop(shared);
    // SAFETY: the current thread's scheduler record holds a reference to
    // its address space until `sched::reap` takes it, which happens only
    // once the thread has switched away for the last time; nothing else
    // replaces it. This function never returns and the thread runs no code
    // after that switch, so the space outlives every use of `space`.
    let space: &SpaceLock = unsafe { &*at };
    // Preemptible, as user mode is (`Host` above).
    super::cpu::enable_interrupts();
    let gs = super::percpu::user_gs_base();
    x64_interp::run::<_, Metal>(space, &from_carrier(regs), gs)
}

/// The interpreter's way out to the NT layer on the aarch64 kernel.
struct Metal;

/// Runs the user-return hook on carried registers, of 32-bit code when
/// `compat`.
fn user_return(regs: X64Regs, compat: bool) -> X64Regs {
    let mut carried = to_carrier(&regs);
    super::syscall::run_user_return_hook_in(&mut carried, compat);
    from_carrier(&carried)
}

/// The trap frame's selectors for code of segment `cs`: 32-bit code's
/// (0x23, its stack 0x2b) or 64-bit user code's.
fn selectors(cs: u16) -> (u64, u64) {
    if cs == x64emu::cpu::CS32 {
        (u64::from(x64_frames::USER32_CS), u64::from(x64_frames::USER_SS))
    } else {
        (u64::from(x64_frames::USER_CS), u64::from(x64_frames::USER_SS))
    }
}

impl Host for Metal {
    /// About 10 ms of program code under QEMU's emulation: how long an
    /// APC, a suspension or a termination may wait for the thread.
    const BUDGET: u64 = 20_000;

    fn syscall(regs: &X64Regs, number: u64) -> X64Regs {
        let mut call = SyscallFrame::from_regs(&to_carrier(regs), number);
        super::syscall::dispatch(Personality::Nt, &mut call);
        let mut carried = crate::sched::take_pending_continue().unwrap_or(call.return_regs());
        super::syscall::run_user_return_hook(&mut carried);
        from_carrier(&carried)
    }

    fn exception(regs: &X64Regs, vector: u64, error: u64, cr2: Option<u64>) -> X64Regs {
        Self::exception_in(regs, x64emu::cpu::CS64, vector, error, cr2).0
    }

    /// The NT layer's handler on x86-64's trap frame, with the selectors
    /// of the code that trapped; it may move the thread to other code
    /// (wow64.dll's dispatcher for an exception in 32-bit code), whose CS
    /// the frame then says.
    fn exception_in(
        regs: &X64Regs,
        cs: u16,
        vector: u64,
        error: u64,
        cr2: Option<u64>,
    ) -> (X64Regs, u16) {
        let (code, stack) = selectors(cs);
        let mut tf = X64Trap::from_user(regs, vector, error, code, stack);
        let raw = EXCEPTION_HANDLER.load(Ordering::Acquire);
        if raw == 0 {
            panic!("x64: exception {vector} at rip {:#x} with no handler", regs.ip());
        }
        // SAFETY: only `set_exception_handler` stores non-zero values, and
        // it stores `ExceptionHandler`s.
        let handler = unsafe { core::mem::transmute::<usize, ExceptionHandler>(raw) };
        handler(&mut tf, cr2);
        let cs = tf.segments().0 as u16;
        (user_return(tf.user_regs(), cs == x64emu::cpu::CS32), cs)
    }

    fn interrupted(regs: &X64Regs) -> X64Regs {
        user_return(*regs, false)
    }

    fn interrupted_in(regs: &X64Regs, cs: u16) -> X64Regs {
        user_return(*regs, cs == x64emu::cpu::CS32)
    }

    /// The thread's user FS base: a WOW64 thread's TEB32 (`load_teb32`).
    fn fs_base() -> u64 {
        super::percpu::user_fs_base()
    }

    /// Every budget: the hook looks at what is pending itself (an ARM64
    /// thread passes through it at every tick).
    fn take_interrupt() -> bool {
        true
    }

    fn load_fx(fx: &mut [u8; LEGACY_SIZE]) {
        fx.copy_from_slice(xstate::save().legacy());
    }

    fn store_fx(fx: &[u8; LEGACY_SIZE]) {
        xstate::restore(&XState::from_legacy(fx));
    }

    fn account(work: &Work) {
        let raw = ACCOUNT.load(Ordering::Acquire);
        if raw != 0 {
            // SAFETY: only `set_account` stores non-zero values, and it
            // stores `Account`s.
            let account = unsafe { core::mem::transmute::<usize, Account>(raw) };
            account(work);
        }
    }

    fn running_at(rip: Option<u64>) {
        let Some((thread, at)) = RUNNING.get(super::percpu::cpu_index() as usize) else {
            return;
        };
        match rip {
            Some(rip) => {
                at.store(rip, Ordering::Relaxed);
                thread.store(crate::sched::current().as_usize() as u64 + 1, Ordering::Relaxed);
            }
            None => thread.store(0, Ordering::Relaxed),
        }
    }
}
