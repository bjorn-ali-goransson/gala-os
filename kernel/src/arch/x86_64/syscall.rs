//! SYSCALL/SYSRET entry and return-to-user.

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicUsize, Ordering};

use super::cpu;
use super::gdt::{KERNEL_CS, USER_CS, USER_SS, USER32_CS};
use super::percpu::{self, KERNEL_RSP_OFFSET, USER_RSP_OFFSET};
pub use crate::arch::x64_frames::{Gpr, SyscallFrame, UserRegs};
use crate::arch::x64_frames::{USER_RFLAGS, USER_SETTABLE_FLAGS, syscall_regs};
use crate::callcosts::{Part, Path};
use crate::mm::paging::USER_END;
use crate::personality::{Dispatchers, NO_DISPATCHER_RESULT, NoDispatcher, Personality};

const IA32_EFER: u32 = 0xc000_0080;
const EFER_SCE: u64 = 1 << 0;
const IA32_STAR: u32 = 0xc000_0081;
const IA32_LSTAR: u32 = 0xc000_0082;
const IA32_CSTAR: u32 = 0xc000_0083;
const IA32_FMASK: u32 = 0xc000_0084;
const IA32_SYSENTER_CS: u32 = 0x174;
const IA32_SYSENTER_ESP: u32 = 0x175;
const IA32_SYSENTER_EIP: u32 = 0x176;
/// RFLAGS bits cleared on SYSCALL: TF, IF, DF, NT, AC. NT because user
/// mode may set it (POPFQ at CPL 3) and SYSCALL would otherwise carry it
/// into the kernel, where the next IRETQ -- an interrupt's return, the
/// return through `enter_user_regs`, a switch to a thread preempted in
/// one -- raises #GP with NT set (Intel SDM Vol. 2, IRET). Interrupt and
/// trap gates clear NT themselves, so with it here no path into the
/// kernel keeps it (ARCHITECTURE "Processor state from user mode").
const FMASK: u64 = (1 << 8) | (1 << 9) | (1 << 10) | (1 << 14) | (1 << 18);
/// RFLAGS bits no return to user mode may carry, whatever the saved
/// flags say: IOPL (12-13), VM (17), VIF (19) and VIP (20). User mode
/// cannot set them; a SYSRET's r11 that had one would be a kernel bug,
/// and this keeps it from becoming user I/O privilege.
const NEVER_USER_FLAGS: u64 = (0b11 << 12) | (1 << 17) | (1 << 19) | (1 << 20);
/// The error code the 32-bit SYSCALL entry gives the #UD it raises
/// (`gala_syscall32_entry`), which `interrupts::dispatch` recognises: a
/// real #UD has none, so its stub pushes 0.
pub(super) const SYSCALL32_MARK: u64 = 0x5c32;

global_asm!(
    r#"
    .section .text.syscall, "ax"
    .global gala_syscall_entry
gala_syscall_entry:
    swapgs
    mov gs:[{user_rsp}], rsp
    mov rsp, gs:[{kernel_rsp}]
    push qword ptr gs:[{user_rsp}]
    push r11
    push rcx
    push rax
    push r10
    push rdx
    push r8
    push r9
    push rdi
    push rsi
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov rdi, rsp
    sti
    cld
    call {dispatch}
    cli
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    pop rsi
    pop rdi
    pop r9
    pop r8
    pop rdx
    pop r10
    pop rax
    pop rcx
    pop r11
    swapgs
    pop rsp
    sysretq

    // SYSCALL from 32-bit code (compatibility mode). On Intel it is #UD
    // and never arrives; AMD's processors enter here, at IA32_CSTAR, with
    // CS from STAR, the user's RSP and GS, rcx the 32-bit instruction
    // after the SYSCALL and r11 the flags (AMD APM Vol. 3, SYSCALL), and
    // interrupts off (FMASK). It is not a system call gala has: build the
    // frame of the #UD an Intel processor raises at the instruction, on
    // the kernel stack, and hand it to the interrupt path as from 32-bit
    // user mode, so the thread gets STATUS_ILLEGAL_INSTRUCTION on both
    // vendors (ARCHITECTURE "WOW64"). ecx and r11 are as SYSCALL left
    // them: what they held before is gone.
    .global gala_syscall32_entry
gala_syscall32_entry:
    swapgs
    mov gs:[{user_rsp}], rsp
    mov rsp, gs:[{kernel_rsp}]
    push {user_ss}
    push qword ptr gs:[{user_rsp}]
    mov dword ptr [rsp + 4], 0
    push r11
    push {user32_cs}
    push rcx
    sub qword ptr [rsp], 2
    mov dword ptr [rsp + 4], 0
    push {mark}
    push 6
    // gala_isr_common swaps GS for a frame from user mode itself.
    swapgs
    jmp gala_isr_common
    "#,
    user_rsp = const USER_RSP_OFFSET,
    kernel_rsp = const KERNEL_RSP_OFFSET,
    dispatch = sym dispatch,
    user_ss = const USER_SS as u64,
    user32_cs = const USER32_CS as u64,
    mark = const SYSCALL32_MARK,
);

unsafe extern "C" {
    fn gala_syscall_entry();
    fn gala_syscall32_entry();
}

pub type Handler = fn(&mut SyscallFrame);

/// The system-call dispatchers, one per personality (`crate::personality`,
/// ROADMAP LX seam 2): a call goes to the one of the calling thread's
/// personality, which the context switch keeps in the per-CPU block.
static DISPATCHERS: Dispatchers = Dispatchers::new();

/// Sets the function the system calls of threads of `personality` are
/// delivered to (on every CPU); `name` names it in logs. Once per
/// personality: a second registration is refused and logged.
pub fn set_handler(personality: Personality, name: &'static str, handler: Handler) {
    if DISPATCHERS.register(personality, name, handler) {
        crate::info!("syscall: personality {personality} dispatches to {name}");
    } else {
        crate::warn!("syscall: personality {personality} already has a dispatcher; {name} ignored");
    }
}

/// Enables SYSCALL on this CPU. Each CPU calls it during its own setup
/// (MSRs are per CPU), before any thread can move between CPUs.
/// IA32_STAR: SYSCALL's kernel CS (SS is CS + 8), and 64-bit SYSRET's
/// base selector (CS = base + 16, SS = base + 8). The base carries RPL 3:
/// AMD's SYSRET loads SS as base + 8 without forcing the RPL (Intel's
/// does), and user mode with SS 0x28 faults at the next IRETQ back to it
/// (gdt.rs's tests check both vendors' rules).
pub(super) const STAR: u64 = (USER32_CS as u64) << 48 | (KERNEL_CS as u64) << 32;

///
/// Every way into ring 0 an instruction gives user mode is set here, none
/// left to the firmware: LSTAR (64-bit SYSCALL), CSTAR (32-bit SYSCALL,
/// which AMD's processors take: `gala_syscall32_entry`) and the SYSENTER
/// MSRs, whose CS of 0 makes SYSENTER #GP in user mode on Intel (it is #UD
/// in long mode on AMD), so it is an exception of the program's and
/// never an entry.
pub fn init_cpu() {
    let star = STAR;
    // SAFETY: architected MSRs. Both entry points switch to the kernel
    // stack set by `percpu::set_kernel_stack` before touching memory, and
    // FMASK keeps interrupts off until they have.
    unsafe {
        cpu::wrmsr(IA32_STAR, star);
        cpu::wrmsr(IA32_LSTAR, gala_syscall_entry as *const () as u64);
        cpu::wrmsr(IA32_CSTAR, gala_syscall32_entry as *const () as u64);
        cpu::wrmsr(IA32_FMASK, FMASK);
        cpu::wrmsr(IA32_SYSENTER_CS, 0);
        cpu::wrmsr(IA32_SYSENTER_ESP, 0);
        cpu::wrmsr(IA32_SYSENTER_EIP, 0);
        cpu::wrmsr(IA32_EFER, cpu::rdmsr(IA32_EFER) | EFER_SCE);
    }
}

extern "C" fn dispatch(frame: &mut SyscallFrame) {
    let personality = percpu::personality();
    if let Err(NoDispatcher(p)) = DISPATCHERS.dispatch(personality, frame) {
        crate::warn!(
            "syscall: no dispatcher for personality {p}: system call {:#x} from rip {:#x} \
             (thread {}) fails with {NO_DISPATCHER_RESULT:#x}",
            frame.rax,
            frame.rip,
            crate::sched::current()
        );
        frame.rax = NO_DISPATCHER_RESULT;
    }
    if crate::callcosts::armed() { go_back::<true>(frame) } else { go_back::<false>(frame) }
}

/// The way back to user mode after a system call: through SYSRET, by
/// returning from here, or through IRETQ. Compiled with and without
/// `callcosts`' mark, as the NT layer's dispatcher is.
fn go_back<const COSTS: bool>(frame: &mut SyscallFrame) {
    let mut path = Path::<COSTS>::start();
    // Nearly every return: nothing is asked of the thread, and SYSRET may
    // take it there.
    if !crate::sched::asked()
        && frame.rip < USER_END - 0x1000
        && !crate::sched::CHECK_USER_RETURN.load(Ordering::Relaxed)
    {
        path.mark(Part::Return);
        frame.rflags &= !NEVER_USER_FLAGS;
        return;
    }
    // NtContinue: return with every register, through IRETQ. Only this
    // thread's request counts (another may have been preempted after
    // making one).
    let pending = crate::sched::take_pending_continue();
    // The return hook sees (and may change) the registers user mode gets.
    let mut regs = pending.unwrap_or_else(|| syscall_regs(frame));
    // A system call always returns to 64-bit code.
    let changed = run_user_return_hook(&mut regs, false);
    path.mark(Part::Return);
    // SYSRET to a non-canonical rip would fault in ring 0 with the user's
    // stack (Intel's SYSRET checks rcx after the switch): such a return
    // goes through IRETQ, whose own check of the registers is
    // `enter_user_regs`'.
    if pending.is_some() || changed || frame.rip >= USER_END - 0x1000 {
        // Nothing on this stack needs dropping: the handler has returned.
        enter_user_regs(&regs);
    }
    frame.rflags &= !NEVER_USER_FLAGS;
}

/// Runs the system call in `frame` as if the thread had just made it
/// (`frame` as the entry path saves it: number in rax, arguments in r10,
/// rdx, r8, r9 and on the user stack), then returns to user mode with its
/// result as SYSRET would (rcx = rip, r11 = rflags). A kernel handover
/// reissues a blocked system call this way in the new kernel
/// (ARCHITECTURE invariant 2). Called on the thread's own kernel stack,
/// with its user GS base and address space in place.
pub fn reissue(frame: &mut SyscallFrame) -> ! {
    dispatch(frame);
    enter_user_regs(&syscall_regs(frame))
}

/// Starts executing user code at `entry` with stack `stack` and `rcx = arg`,
/// using the GS base set by `percpu::set_user_gs_base`. Never returns; the
/// thread re-enters the kernel only through syscalls and interrupts.
pub fn enter_user(entry: u64, stack: u64, arg: u64) -> ! {
    assert!(entry < USER_END && stack < USER_END, "user entry outside user space");
    assert!(percpu::kernel_stack() != 0, "no kernel stack for user entry");
    // SAFETY: switches to ring 3 at a user address with user selectors;
    // user code can only reach memory mapped user-accessible, and returns to
    // the kernel via the IDT/SYSCALL paths with the kernel stack checked above.
    unsafe {
        asm!(
            "cli",
            "swapgs",
            "push {ss}",
            "push rsi",
            "push {rflags}",
            "push {cs}",
            "push rdi",
            "xor eax, eax",
            "xor ebx, ebx",
            "xor edx, edx",
            "xor esi, esi",
            "xor edi, edi",
            "xor ebp, ebp",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "xor r12d, r12d",
            "xor r13d, r13d",
            "xor r14d, r14d",
            "xor r15d, r15d",
            "iretq",
            ss = const USER_SS as u64,
            cs = const USER_CS as u64,
            rflags = const USER_RFLAGS,
            in("rdi") entry,
            in("rsi") stack,
            in("rcx") arg,
            options(noreturn),
        )
    }
}

/// Enters user mode with every general-purpose register from `regs`, using
/// the GS base set by `percpu::set_user_gs_base`. Never returns.
///
/// A rip or rsp outside user space is not given to IRETQ (a non-canonical
/// rip faults in ring 0, after the `swapgs`): the thread takes the fault
/// the program's own jump there would have (`interrupts::refuse_return`),
/// and goes on with whatever its personality made of it.
pub fn enter_user_regs(regs: &UserRegs) -> ! {
    // A system call's or a new thread's return is to 64-bit code.
    let mut r =
        if regs.is_valid() { *regs } else { super::interrupts::refuse_return(regs, false).0 };
    assert!(percpu::kernel_stack() != 0, "no kernel stack for user entry");
    r.rflags = (r.rflags & USER_SETTABLE_FLAGS) | USER_RFLAGS;
    // SAFETY: as in `enter_user`; `r` lives on this stack, which stays
    // mapped until the `iretq` (the last instruction reading it).
    unsafe {
        asm!(
            "cli",
            "swapgs",
            "push {ss}",
            "push qword ptr [rdi + 32]", // rsp
            "push qword ptr [rdi + 136]", // rflags
            "push {cs}",
            "push qword ptr [rdi + 128]", // rip
            "mov rax, [rdi + 0]",
            "mov rcx, [rdi + 8]",
            "mov rdx, [rdi + 16]",
            "mov rbx, [rdi + 24]",
            "mov rbp, [rdi + 40]",
            "mov rsi, [rdi + 48]",
            "mov r8, [rdi + 64]",
            "mov r9, [rdi + 72]",
            "mov r10, [rdi + 80]",
            "mov r11, [rdi + 88]",
            "mov r12, [rdi + 96]",
            "mov r13, [rdi + 104]",
            "mov r14, [rdi + 112]",
            "mov r15, [rdi + 120]",
            "mov rdi, [rdi + 56]",
            "iretq",
            ss = const USER_SS as u64,
            cs = const USER_CS as u64,
            in("rdi") &r,
            options(noreturn),
        )
    }
}

/// Makes the current system call return to user mode with `regs` (all
/// general-purpose registers, unlike SYSRET) instead of its frame.
pub fn continue_with(regs: UserRegs) {
    crate::sched::set_pending_continue(regs);
}

static USER_RETURN_HOOK: AtomicUsize = AtomicUsize::new(0);

/// What the user-return hook gets: the registers user mode resumes with
/// and whether that is 32-bit code (an interrupt in compatibility mode,
/// CS 0x23: a WOW64 thread); it returns true if it changed them.
pub type UserReturnHook = fn(&mut UserRegs, bool) -> bool;

/// Registers a function run on the way back to user mode from a system
/// call or interrupt, in kernel context, when something is asked of the
/// thread (`sched::ask`: a pending termination or suspension). It may not
/// return.
pub fn set_user_return_hook(hook: UserReturnHook) {
    USER_RETURN_HOOK.store(hook as usize, Ordering::Release);
}

pub(super) fn run_user_return_hook(regs: &mut UserRegs, compat: bool) -> bool {
    let raw = USER_RETURN_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return false;
    }
    let changed = crate::sched::asked() && crate::sched::take_asked() && {
        // SAFETY: only `set_user_return_hook` stores non-zero values, and
        // it stores `UserReturnHook`s.
        let hook = unsafe { core::mem::transmute::<usize, UserReturnHook>(raw) };
        hook(regs, compat)
    };
    if crate::sched::CHECK_USER_RETURN.load(Ordering::Relaxed) {
        crate::sched::check_user_return();
    }
    changed
}
