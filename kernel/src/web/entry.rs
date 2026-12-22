//! The browser's user mode (ROADMAP WA milestone 2): a program thread's
//! x86-64 code runs in the interpreter (`arch::x64_interp`), on the
//! thread's own Worker, reading and writing the process's memory through
//! its software address space; its system calls and exceptions come here
//! and go to the NT layer as gala-um's signal handlers send them
//! (kernel/src/hosted/entry.rs, whose `--interp` path this is without the
//! signals). A thread ends inside a system call (`Threads::exit`).

use core::cell::{Cell, RefCell};
use std::sync::OnceLock;

use crate::arch::interrupts::TrapFrame;
use crate::arch::syscall::{SyscallFrame, UserRegs};
use crate::personality::{Dispatchers, NO_DISPATCHER_RESULT, NoDispatcher, Personality};

use super::memory::SharedUserSpace;

/// The system-call dispatchers, one per personality.
static SYSCALL_HANDLER: Dispatchers = Dispatchers::new();
static RETURN_HOOK: OnceLock<fn(&mut UserRegs, bool) -> bool> = OnceLock::new();
static EXCEPTION_HANDLER: OnceLock<fn(&mut TrapFrame, Option<u64>)> = OnceLock::new();

std::thread_local! {
    /// Registers the current system call returns with (NtContinue).
    static PENDING: Cell<Option<UserRegs>> = const { Cell::new(None) };
    /// This thread's user GS base (its TEB).
    static GS_BASE: Cell<u64> = const { Cell::new(0) };
    /// This thread's personality (its process's).
    static PERSONALITY: Cell<Personality> = const { Cell::new(Personality::Nt) };
    /// The thread's address space, which the interpreter reads its
    /// program's memory through (the thread keeps it alive, as in the
    /// kernel).
    static SPACE: RefCell<Option<SharedUserSpace>> = const { RefCell::new(None) };
}

pub fn set_syscall_handler(
    personality: Personality,
    name: &'static str,
    handler: fn(&mut SyscallFrame),
) {
    if SYSCALL_HANDLER.register(personality, name, handler) {
        crate::info!("syscall: personality {personality} dispatches to {name}");
    } else {
        crate::warn!("syscall: personality {personality} already has a dispatcher; {name} ignored");
    }
}

pub fn set_user_return_hook(hook: fn(&mut UserRegs, bool) -> bool) {
    let _ = RETURN_HOOK.set(hook);
}

pub fn set_user_exception_handler(handler: fn(&mut TrapFrame, Option<u64>)) {
    let _ = EXCEPTION_HANDLER.set(handler);
}

pub fn continue_with(regs: UserRegs) {
    PENDING.with(|p| p.set(Some(regs)));
}

/// A program thread's setup, on its own Worker before its entry runs:
/// from here on it runs only on one of gala's processors (cpus.rs).
pub fn init_thread(space: SharedUserSpace, gs_base: u64, personality: Personality) {
    SPACE.with(|s| *s.borrow_mut() = Some(space));
    GS_BASE.with(|g| g.set(gs_base));
    PERSONALITY.with(|p| p.set(personality));
    super::cpus::start_thread();
}

/// The user-return hook (APCs, suspension, termination), then the
/// processor's scheduling point (cpus.rs: a spent quantum, an affinity
/// that moved the thread), where it holds no lock.
fn user_return(regs: &mut UserRegs) {
    if let Some(hook) = RETURN_HOOK.get() {
        // No 32-bit code runs here.
        hook(regs, false);
    }
    super::cpus::point(false);
}

/// A system call: the personality's dispatcher, then the registers it
/// returns with (rcx = rip, r11 = rflags; or NtContinue's).
fn dispatch_syscall(regs: &UserRegs, number: u64) -> UserRegs {
    let mut frame = SyscallFrame::from_regs(regs, number);
    let personality = PERSONALITY.with(Cell::get);
    if let Err(NoDispatcher(p)) = SYSCALL_HANDLER.dispatch(personality, &mut frame) {
        crate::warn!(
            "syscall: no dispatcher for personality {p}: system call {:#x} from rip {:#x} \
             (thread {}) fails with {NO_DISPATCHER_RESULT:#x}",
            frame.number(),
            frame.ip(),
            super::threads::current().as_usize()
        );
        frame.set_result(NO_DISPATCHER_RESULT);
    }
    PENDING.with(Cell::take).unwrap_or_else(|| frame.return_regs())
}

/// The interpreter's way out to the NT layer.
struct Interpreted;

impl crate::arch::x64_interp::Host for Interpreted {
    fn syscall(regs: &UserRegs, number: u64) -> UserRegs {
        let mut regs = dispatch_syscall(regs, number);
        user_return(&mut regs);
        regs
    }
    fn exception(regs: &UserRegs, vector: u64, error: u64, cr2: Option<u64>) -> UserRegs {
        // 64-bit user code's selectors.
        let mut tf = TrapFrame::from_user(regs, vector, error, 0x33, 0x2b);
        if let Some(handler) = EXCEPTION_HANDLER.get() {
            handler(&mut tf, cr2);
        }
        let mut regs = tf.user_regs();
        user_return(&mut regs);
        regs
    }
    fn interrupted(regs: &UserRegs) -> UserRegs {
        let mut regs = *regs;
        user_return(&mut regs);
        regs
    }
    /// A budget's end: the processor's scheduling point (cpus.rs).
    fn budget_end() {
        super::cpus::point(false);
    }
    fn take_interrupt() -> bool {
        super::threads::take_interrupt()
    }
    /// The run's counters (`report`, at `run=`'s end) and the process's
    /// (its `x64emu:` and `x64wasm:` lines when it ends).
    fn account(work: &crate::arch::x64_interp::Work) {
        crate::arch::x64_interp::account_run(work);
        if let Some(process) = crate::nt::process::current() {
            process.x64emu.add(work);
        }
    }
}

/// Enters the program's code with `regs`: the interpreter runs it on this
/// Worker from now on.
pub fn enter_user(regs: &UserRegs) -> ! {
    let gs = GS_BASE.with(Cell::get);
    let space = SPACE.with(|s| s.borrow().clone());
    let Some(space) = space else {
        crate::error!(
            "x64emu: thread {} has no address space",
            super::threads::current().as_usize()
        );
        super::threads::exit();
    };
    crate::arch::x64_interp::run::<_, Interpreted>(&*space, regs, gs)
}
