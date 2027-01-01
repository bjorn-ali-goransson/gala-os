//! Interrupt descriptor table, entry stubs and the Rust-level dispatcher.

use core::arch::{asm, global_asm};
use core::fmt;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use super::gdt::{self, KERNEL_CS};
use super::sync::HwCell;

pub use crate::arch::trap::{CpuMode, Fault, FaultAccess, TrapKind};
use crate::arch::x64_frames::UserRegs;
pub use crate::arch::x64_frames::{
    TrapFrame, VECTOR_BREAKPOINT, VECTOR_DOUBLE_FAULT, VECTOR_NMI, VECTOR_PAGE_FAULT,
};

/// #UD, invalid opcode.
const VECTOR_INVALID_OPCODE: u8 = 6;

/// First vector available for device and IPI interrupts.
pub const FIRST_EXTERNAL_VECTOR: u8 = 32;

// 256 stubs, each padded to 16 bytes so that stub N is at `isr_stubs + 16 * N`.
// Vectors where the CPU pushes no error code push a 0 to keep the frame uniform.
// The common path swaps GS when coming from user mode (CS RPL != 0).
global_asm!(
    r#"
    .section .text.isr, "ax"
    .balign 16
    .global gala_isr_stubs
gala_isr_stubs:
    .set vec, 0
    .rept 256
        .balign 16
        .if (vec == 8) || ((vec >= 10) && (vec <= 14)) || (vec == 17) || (vec == 21) || (vec == 29) || (vec == 30)
        .else
            push 0
        .endif
        push vec
        jmp gala_isr_common
        .set vec, vec + 1
    .endr

    // Also the 32-bit SYSCALL entry's way to its #UD (syscall.rs).
    .global gala_isr_common
gala_isr_common:
    test byte ptr [rsp + 24], 3
    jz 1f
    swapgs
1:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rdi, rsp
    cld
    call {dispatch}
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    test byte ptr [rsp + 24], 3
    jz 2f
    swapgs
2:
    add rsp, 16
    iretq
    "#,
    dispatch = sym dispatch,
);

unsafe extern "C" {
    static gala_isr_stubs: [u8; 256 * 16];
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Gate {
    offset_low: u16,
    selector: u16,
    ist: u8,
    attributes: u8,
    offset_mid: u16,
    offset_high: u32,
    _reserved: u32,
}

impl Gate {
    const MISSING: Gate = Gate {
        offset_low: 0,
        selector: 0,
        ist: 0,
        attributes: 0,
        offset_mid: 0,
        offset_high: 0,
        _reserved: 0,
    };

    /// A 64-bit interrupt gate; `dpl` 3 lets user mode raise it with `int`.
    fn interrupt(handler: u64, ist: u8, dpl: u8) -> Gate {
        Gate {
            offset_low: handler as u16,
            selector: KERNEL_CS,
            ist,
            attributes: 0x8e | (dpl & 3) << 5, // present, 64-bit interrupt gate
            offset_mid: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            _reserved: 0,
        }
    }
}

#[repr(C, align(16))]
struct Idt([Gate; 256]);

// Written once by `init` before interrupts are enabled; then read-only.
static IDT: HwCell<Idt> = HwCell::new(Idt([Gate::MISSING; 256]));
static INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Installs the IDT on the boot CPU. Requires `gdt::init_bsp` first.
pub fn init() {
    assert!(!INITIALIZED.swap(true, Ordering::SeqCst), "IDT initialized twice");
    // SAFETY: `INITIALIZED` makes this the only writer, and interrupts are
    // disabled so the CPU does not read the table while it is being filled.
    unsafe {
        let base = (&raw const gala_isr_stubs) as u64;
        let idt = &mut *IDT.get();
        for (vector, gate) in idt.0.iter_mut().enumerate() {
            let ist = match vector as u8 {
                VECTOR_DOUBLE_FAULT => gdt::IST_DOUBLE_FAULT,
                VECTOR_NMI => gdt::IST_NMI,
                18 => gdt::IST_MACHINE_CHECK,
                _ => 0,
            };
            // int3 is allowed from user mode (it raises STATUS_BREAKPOINT
            // there); other vectors raised by `int n` from ring 3 are #GP.
            let dpl = if vector as u8 == VECTOR_BREAKPOINT { 3 } else { 0 };
            *gate = Gate::interrupt(base + 16 * vector as u64, ist, dpl);
        }
    }
    load();
}

/// Loads the IDT on this CPU (other CPUs share the boot CPU's table, which
/// is only read after `init`).
pub fn load() {
    let pointer = super::gdt::descriptor_pointer(IDT.get().cast(), size_of::<Idt>());
    // SAFETY: the table is filled by `init` before any CPU loads it and
    // never changes afterwards.
    unsafe { asm!("lidt [{}]", in(reg) &pointer, options(readonly, nostack, preserves_flags)) };
}

/// Handler for an external interrupt vector.
pub type Handler = fn(&mut TrapFrame);

static HANDLERS: [AtomicUsize; 256 - FIRST_EXTERNAL_VECTOR as usize] =
    [const { AtomicUsize::new(0) }; 256 - FIRST_EXTERNAL_VECTOR as usize];
static BREAKPOINTS: AtomicU64 = AtomicU64::new(0);
static USER_EXCEPTION_HANDLER: AtomicUsize = AtomicUsize::new(0);
static NMI_HANDLER: AtomicUsize = AtomicUsize::new(0);
static NMIS: AtomicU64 = AtomicU64::new(0);

/// Handler for non-maskable interrupts (a state dump on request: xtask
/// injects one with QEMU's `nmi` when a boot test times out). It runs
/// with every interrupt blocked, possibly while this CPU holds any lock:
/// it may only use atomics and `try_lock`.
pub type NmiHandler = fn(&TrapFrame);

pub use crate::arch::x64_frames::{IP_NAME, SP_NAME, exception_name};

/// Routes NMIs to `handler` (without one they are ignored).
pub fn set_nmi_handler(handler: NmiHandler) {
    NMI_HANDLER.store(handler as usize, Ordering::Release);
}

/// The NMIs taken so far (one a device sends must not reach a CPU:
/// `pcitest=intremap_fault`).
pub fn nmis() -> u64 {
    NMIS.load(Ordering::Relaxed)
}

/// Handler for CPU exceptions raised in user mode: `(frame, cr2)`.
pub type UserExceptionHandler = fn(&mut TrapFrame, Option<u64>);

/// Routes exceptions from user mode to `handler` instead of panicking.
pub fn set_user_exception_handler(handler: UserExceptionHandler) {
    USER_EXCEPTION_HANDLER.store(handler as usize, Ordering::Release);
}

/// Registers `handler` for external `vector`, replacing any previous one.
pub fn set_handler(vector: u8, handler: Handler) {
    assert!(vector >= FIRST_EXTERNAL_VECTOR, "vector {vector} is a CPU exception");
    HANDLERS[usize::from(vector - FIRST_EXTERNAL_VECTOR)]
        .store(handler as usize, Ordering::Release);
}

/// Executes `int3`; the handler counts it and returns.
pub fn breakpoint() {
    // SAFETY: the #BP handler returns to the next instruction with all
    // registers restored.
    unsafe { asm!("int3", options(nomem, nostack)) };
}

pub fn breakpoint_count() -> u64 {
    BREAKPOINTS.load(Ordering::Relaxed)
}

extern "C" fn dispatch(frame: &mut TrapFrame) {
    let vector = frame.vector as u8;
    // First: an NMI from user mode is no exception of the program's, and
    // it must not run the user-return hook (it may come at any point).
    if vector == VECTOR_NMI {
        nmi(frame);
        return;
    }
    if vector == VECTOR_INVALID_OPCODE && frame.error_code == super::syscall::SYSCALL32_MARK {
        syscall32(frame);
    }
    if vector < FIRST_EXTERNAL_VECTOR && frame.from_user_mode() {
        let raw = USER_EXCEPTION_HANDLER.load(Ordering::Acquire);
        if raw != 0 {
            let cr2 = (vector == VECTOR_PAGE_FAULT).then(super::cpu::read_cr2);
            // SAFETY: only `set_user_exception_handler` stores non-zero
            // values, and it stores `UserExceptionHandler`s.
            let handler = unsafe { core::mem::transmute::<usize, UserExceptionHandler>(raw) };
            handler(frame, cr2);
            user_return(frame);
            return;
        }
    }
    if vector == VECTOR_BREAKPOINT {
        BREAKPOINTS.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if vector < FIRST_EXTERNAL_VECTOR {
        // First on the phase port: the report below may not get out.
        super::bootphase::fault(vector, frame.rip, frame.error_code);
        let cr2 = (vector == VECTOR_PAGE_FAULT).then(super::cpu::read_cr2);
        panic!("{}", ExceptionReport { frame, cr2 });
    }
    let raw = HANDLERS[usize::from(vector - FIRST_EXTERNAL_VECTOR)].load(Ordering::Acquire);
    if raw == 0 {
        crate::warn!("unexpected interrupt vector {vector}");
        return;
    }
    // SAFETY: only `set_handler` stores non-zero values, and it stores `Handler`s.
    let handler: Handler = unsafe { core::mem::transmute::<usize, Handler>(raw) };
    handler(frame);
    if frame.from_user_mode() {
        user_return(frame);
    }
}

const IA32_GS_BASE: u32 = 0xc000_0101;

fn nmi(frame: &TrapFrame) {
    NMIS.fetch_add(1, Ordering::Relaxed);
    let raw = NMI_HANDLER.load(Ordering::Acquire);
    if raw == 0 {
        return;
    }
    // An NMI can arrive in kernel mode before the entry code's `swapgs`
    // (right after `syscall`) or after the exit's: the GS base is then
    // the user's (a lower-half address), and the per-CPU data is in
    // IA32_KERNEL_GS_BASE. Swap for the handler and back.
    // SAFETY: reading IA32_GS_BASE has no side effects.
    let user_gs =
        !frame.from_user_mode() && (unsafe { super::cpu::rdmsr(IA32_GS_BASE) } as i64) >= 0;
    if user_gs {
        // SAFETY: GS holds the user base here and the kernel's is in
        // IA32_KERNEL_GS_BASE; swapped back below before returning.
        unsafe { asm!("swapgs", options(nomem, nostack, preserves_flags)) };
    }
    // SAFETY: only `set_nmi_handler` stores non-zero values, and it
    // stores `NmiHandler`s.
    let handler = unsafe { core::mem::transmute::<usize, NmiHandler>(raw) };
    handler(frame);
    if user_gs {
        // SAFETY: restores the GS base the interrupted code had.
        unsafe { asm!("swapgs", options(nomem, nostack, preserves_flags)) };
    }
}

/// Runs the user-return hook on an interrupt frame from user mode.
fn user_return(frame: &mut TrapFrame) {
    // Nearly every return: nothing is asked of the thread, and the frame
    // goes back as it is.
    if !crate::sched::asked()
        && frame.rip < crate::mm::paging::USER_END
        && frame.rsp < crate::mm::paging::USER_END
        && !crate::sched::CHECK_USER_RETURN.load(Ordering::Relaxed)
    {
        return;
    }
    let mut regs = crate::arch::x64_frames::trap_regs(frame);
    let compat = frame.cs == u64::from(super::gdt::USER32_CS);
    let changed = super::syscall::run_user_return_hook(&mut regs, compat);
    // What the frame's IRETQ returns to: a rip or rsp outside user space
    // from whoever changed it (the hook, or a handler before it) is
    // refused here rather than faulting in ring 0.
    let valid = regs.is_valid();
    if !valid {
        let (after, (cs, ss)) = refuse_return(&regs, compat);
        regs = after;
        frame.set_segments(cs, ss);
    }
    if changed || !valid {
        crate::arch::x64_frames::set_trap_regs(frame, &regs);
    }
}

/// How many refused returns `refuse_return` logs; the rest are counted
/// in the line that says so.
const REFUSALS_LOGGED: u64 = 16;
static REFUSALS: AtomicU64 = AtomicU64::new(0);

/// A return to user mode with a rip or rsp outside user space, which no
/// IRETQ is given (one to a non-canonical rip faults in ring 0, on the
/// user's GS; ARCHITECTURE "Processor state from user mode"). Every path
/// that takes registers from a program checks them first (NtContinue,
/// NtSetContextThread, rt_sigreturn, a signal's handler), so this is the
/// last guard, for a path that forgot: the thread takes the page fault
/// its own jump there would have -- an instruction fetch at rip, or a
/// write at rsp -- through the personality's exception handler, and the
/// registers it resumes with are those the handler and the user-return
/// hook leave (an exception dispatcher's, or none: the hook ends a
/// terminated thread). Logged with the thread and the registers.
///
/// Returns the registers and the code and stack selectors (a WOW64
/// thread's exception dispatcher is 64-bit code). Panics only if the
/// handler and the hook leave a state outside user space again, which is
/// a broken personality, not a program.
pub(super) fn refuse_return(regs: &UserRegs, compat: bool) -> (UserRegs, (u64, u64)) {
    const PF_WRITE: u64 = 1 << 1;
    const PF_USER: u64 = 1 << 2;
    const PF_FETCH: u64 = 1 << 4;
    let (address, error) = if regs.ip() >= crate::mm::paging::USER_END {
        (regs.ip(), PF_USER | PF_FETCH)
    } else {
        (regs.sp(), PF_USER | PF_WRITE)
    };
    let n = REFUSALS.fetch_add(1, Ordering::Relaxed);
    if n < REFUSALS_LOGGED {
        crate::warn!(
            "user return refused: thread {} would return to rip {:#x} rsp {:#x}, outside user \
             space; it takes a page fault at {address:#x} instead{}",
            crate::sched::current(),
            regs.ip(),
            regs.sp(),
            if n + 1 == REFUSALS_LOGGED { " (further refusals are not logged)" } else { "" }
        );
    }
    let (cs, ss) = if compat {
        (super::gdt::USER32_CS, super::gdt::USER_SS)
    } else {
        (super::gdt::USER_CS, super::gdt::USER_SS)
    };
    let mut frame = TrapFrame::from_user(
        regs,
        u64::from(VECTOR_PAGE_FAULT),
        error,
        u64::from(cs),
        u64::from(ss),
    );
    let raw = USER_EXCEPTION_HANDLER.load(Ordering::Acquire);
    assert!(raw != 0, "a user return outside user space, and no user exception handler");
    // SAFETY: only `set_user_exception_handler` stores non-zero values,
    // and it stores `UserExceptionHandler`s.
    let handler = unsafe { core::mem::transmute::<usize, UserExceptionHandler>(raw) };
    handler(&mut frame, Some(address));
    let mut after = crate::arch::x64_frames::trap_regs(&frame);
    let segments = frame.segments();
    super::syscall::run_user_return_hook(
        &mut after,
        segments.0 == u64::from(super::gdt::USER32_CS),
    );
    assert!(
        after.is_valid(),
        "the personality's exception handler left rip {:#x} rsp {:#x} outside user space",
        after.ip(),
        after.sp()
    );
    (after, segments)
}

/// How many 32-bit SYSCALLs `syscall32` logs.
const SYSCALL32_LOGGED: u64 = 16;
static SYSCALL32S: AtomicU64 = AtomicU64::new(0);

/// A SYSCALL from 32-bit code that the processor delivered to
/// `gala_syscall32_entry` (AMD's, and QEMU's TCG) rather than raising
/// #UD itself (Intel's): logged, then an invalid opcode like Intel's,
/// its error code the 0 a real #UD has.
fn syscall32(frame: &mut TrapFrame) {
    frame.error_code = 0;
    let n = SYSCALL32S.fetch_add(1, Ordering::Relaxed);
    if n < SYSCALL32_LOGGED {
        crate::warn!(
            "syscall32: thread {} executed SYSCALL in 32-bit code at {:#x}; the processor \
             entered through IA32_CSTAR, and the thread gets an invalid opcode as on Intel{}",
            crate::sched::current(),
            frame.rip,
            if n + 1 == SYSCALL32_LOGGED { " (further ones are not logged)" } else { "" }
        );
    }
}

struct ExceptionReport<'a> {
    frame: &'a TrapFrame,
    cr2: Option<u64>,
}

impl fmt::Display for ExceptionReport<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fr = self.frame;
        writeln!(
            f,
            "CPU exception: {} error={:#x}",
            exception_name(fr.vector as u8),
            fr.error_code
        )?;
        if let Some(cr2) = self.cr2 {
            writeln!(f, "  cr2={cr2:#018x}")?;
        }
        writeln!(f, "  rip={:#018x} cs={:#06x} rflags={:#010x}", fr.rip, fr.cs, fr.rflags)?;
        writeln!(f, "  rsp={:#018x} ss={:#06x}", fr.rsp, fr.ss)?;
        writeln!(
            f,
            "  rax={:#018x} rbx={:#018x} rcx={:#018x} rdx={:#018x}",
            fr.rax, fr.rbx, fr.rcx, fr.rdx
        )?;
        writeln!(
            f,
            "  rsi={:#018x} rdi={:#018x} rbp={:#018x} r8 ={:#018x}",
            fr.rsi, fr.rdi, fr.rbp, fr.r8
        )?;
        writeln!(
            f,
            "  r9 ={:#018x} r10={:#018x} r11={:#018x} r12={:#018x}",
            fr.r9, fr.r10, fr.r11, fr.r12
        )?;
        write!(f, "  r13={:#018x} r14={:#018x} r15={:#018x}", fr.r13, fr.r14, fr.r15)
    }
}

#[allow(unconditional_recursion)]
fn recurse(depth: u64) -> u64 {
    let buf = core::hint::black_box([depth; 32]);
    recurse(depth + 1) + buf[31]
}

/// Triggers `fault`. The exception handlers treat every fault as fatal, so
/// this does not return.
pub fn provoke(fault: Fault) -> ! {
    match fault {
        // SAFETY: `ud2` raises #UD and touches no memory.
        Fault::InvalidOpcode => unsafe { asm!("ud2", options(nomem, nostack)) },
        // SAFETY: Limine does not map the first page (base revision >= 1), so
        // this read faults instead of reading memory.
        Fault::PageFault => unsafe {
            core::ptr::read_volatile(core::ptr::without_provenance::<u64>(0x8));
        },
        Fault::StackOverflow => {
            recurse(0);
        }
    }
    unreachable!("provoked {fault:?} did not fault")
}
