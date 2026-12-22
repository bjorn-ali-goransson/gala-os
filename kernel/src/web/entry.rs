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
    /// This thread's user GS base (its TEB; a Linux thread's GS).
    static GS_BASE: Cell<u64> = const { Cell::new(0) };
    /// This thread's user FS base: a Linux thread's TLS (arch_prctl,
    /// CLONE_SETTLS, a new image: `set_user_bases`); 0 for an NT thread
    /// (Windows' x64 code has no use for FS).
    static FS_BASE: Cell<u64> = const { Cell::new(0) };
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

/// The calling thread's user FS and GS bases (`UserEntry::user_bases`:
/// Linux's arch_prctl, a clone's or a fork's thread).
pub fn user_bases() -> (u64, u64) {
    (FS_BASE.with(Cell::get), GS_BASE.with(Cell::get))
}

/// Sets the calling thread's user FS and/or GS base from now on
/// (`UserEntry::set_user_bases`: arch_prctl, CLONE_SETTLS, a new image,
/// a new thread's start). The interpreter takes them after the call
/// that set them (`Interpreted::user_bases`) or at the thread's entry
/// (`Interpreted::fs_base`, `enter_user`); they are the thread's own
/// storage, so they go with it to another processor's Worker.
pub fn set_user_bases(fs: Option<u64>, gs: Option<u64>) -> bool {
    if let Some(fs) = fs {
        FS_BASE.with(|f| f.set(fs));
    }
    if let Some(gs) = gs {
        GS_BASE.with(|g| g.set(gs));
    }
    true
}

/// A program thread's setup, on its own Worker before its entry runs:
/// from here on it runs only on one of gala's processors (cpus.rs).
pub fn init_thread(space: SharedUserSpace, gs_base: u64, personality: Personality) {
    SPACE.with(|s| *s.borrow_mut() = Some(space));
    GS_BASE.with(|g| g.set(gs_base));
    PERSONALITY.with(|p| p.set(personality));
    super::cpus::start_thread();
}

/// The user-return hook (APCs, suspension, termination). The processor's
/// scheduling point follows at the interpreter's loop's top
/// (`Interpreted::boundary`).
fn user_return(regs: &mut UserRegs) {
    if let Some(hook) = RETURN_HOOK.get() {
        // No 32-bit code runs here.
        hook(regs, false);
    }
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
    /// Between two instructions, after any user-return hook: the
    /// processor's scheduling point (cpus.rs: a spent quantum, an
    /// affinity that moved the thread), where with Workers as CPUs the
    /// thread may move to another processor's Worker (it keeps `cpu` and
    /// its stack ends; `resume_user` goes on there).
    fn boundary(cpu: &x64emu::Cpu) {
        super::cpus::boundary(cpu);
    }
    fn take_interrupt() -> bool {
        super::threads::take_interrupt()
    }
    /// A Linux thread's TLS as its start left it (`set_user_bases`); 0
    /// for an NT thread.
    fn fs_base() -> u64 {
        FS_BASE.with(Cell::get)
    }
    /// A Linux thread's bases as its system calls left them
    /// (`set_user_bases`: arch_prctl, execve); an NT thread's are its own.
    fn user_bases(fs: u64, gs: u64) -> (u64, u64) {
        if PERSONALITY.with(Cell::get) == Personality::Linux { user_bases() } else { (fs, gs) }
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

/// The thread's address space, which `init_thread` gave it for good (a
/// reference, not a clone: a stack that ends by a throw, at the thread's
/// end or at a move to another Worker, drops nothing it holds).
fn space() -> &'static super::memory::SpaceLock {
    let space =
        SPACE.with(|s| s.borrow().as_ref().map(|a| &**a as *const super::memory::SpaceLock));
    match space {
        // SAFETY: the address of the space `SPACE` holds, which
        // `init_thread` set once and nothing clears or replaces: it lives
        // as long as the thread's storage, which is the thread's for good
        // (threads.rs); the reference is only used on this thread.
        Some(p) => unsafe { &*p },
        None => {
            crate::error!(
                "x64emu: thread {} has no address space",
                super::threads::current().as_usize()
            );
            super::threads::exit();
        }
    }
}

/// Enters the program's code with `regs`: the interpreter runs it on this
/// Worker from now on.
pub fn enter_user(regs: &UserRegs) -> ! {
    let gs = GS_BASE.with(Cell::get);
    crate::arch::x64_interp::run::<_, Interpreted>(space(), regs, gs)
}

/// Goes on with the program's code from `cpu`, which the thread kept when
/// it moved here from another processor's Worker (`cpus::boundary`).
pub fn resume_user(cpu: x64emu::Cpu) -> ! {
    crate::arch::x64_interp::resume::<_, Interpreted>(space(), cpu)
}
