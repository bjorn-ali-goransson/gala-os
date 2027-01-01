//! Per-CPU data reached through the GS base while in kernel mode.
//!
//! In kernel mode `IA32_GS_BASE` points at this CPU's `PerCpu` and
//! `IA32_KERNEL_GS_BASE` holds the user GS base (the TEB); `swapgs` on every
//! user/kernel transition exchanges them.

use core::mem::offset_of;

use super::cpu;
use super::gdt::{self, Tss};
use super::sync::HwCell;

const IA32_GS_BASE: u32 = 0xc000_0101;
const IA32_KERNEL_GS_BASE: u32 = 0xc000_0102;
const IA32_FS_BASE: u32 = 0xc000_0100;

#[repr(C)]
pub struct PerCpu {
    self_ptr: u64,
    /// Top of the current thread's kernel stack (loaded on SYSCALL).
    kernel_rsp: u64,
    /// Scratch slot for the user rsp during SYSCALL entry.
    user_rsp: u64,
    /// Index of this CPU (0 for the boot CPU), also in IA32_TSC_AUX.
    index: u64,
    /// This CPU's TSS.
    tss: *mut Tss,
    /// The personality of the thread running here (`Personality::index`),
    /// whose dispatcher its system calls go to (`syscall::dispatch`).
    personality: u64,
    /// The FS base loaded for user mode (IA32_FS_BASE), kept here so a
    /// switch between threads with the same one (every NT thread: 0)
    /// costs no MSR write.
    user_fs_base: u64,
    /// The client id of the thread running here (an NT thread id, a Linux
    /// tid; 0 for kernel threads): what the event stream names as the
    /// thread doing the work (`"by"`). galavm's profiler reads it from
    /// outside (`galavm/src/samples.rs`), at `CLIENT_OFFSET`.
    client: u64,
    /// The DR7 of the debug registers loaded here, kept so a switch
    /// between threads that watch nothing (nearly every switch) costs no
    /// register write at all, as `user_fs_base` saves its MSR write.
    debug_control: u64,
    /// The own block of the thread running here (`sched::switch`'s `Own`);
    /// null before the scheduler has one.
    own: *const (),
}

impl PerCpu {
    pub const fn new() -> Self {
        PerCpu {
            self_ptr: 0,
            kernel_rsp: 0,
            user_rsp: 0,
            index: 0,
            tss: core::ptr::null_mut(),
            personality: 0,
            user_fs_base: 0,
            client: 0,
            debug_control: 0,
            own: core::ptr::null(),
        }
    }
}

impl Default for PerCpu {
    fn default() -> Self {
        Self::new()
    }
}

pub const KERNEL_RSP_OFFSET: usize = offset_of!(PerCpu, kernel_rsp);
pub const USER_RSP_OFFSET: usize = offset_of!(PerCpu, user_rsp);
const INDEX_OFFSET: usize = offset_of!(PerCpu, index);
const PERSONALITY_OFFSET: usize = offset_of!(PerCpu, personality);
const CLIENT_OFFSET: usize = offset_of!(PerCpu, client);
const OWN_OFFSET: usize = offset_of!(PerCpu, own);
const _: () = assert!(CLIENT_OFFSET == 56, "galavm/src/samples.rs's CLIENT says so too");

/// The boot CPU's block; other CPUs' are allocated by `smp`. Each block is
/// written only by its own CPU, with interrupts disabled.
static BSP: HwCell<PerCpu> = HwCell::new(PerCpu::new());

/// Sets up the boot CPU's block. Requires `gdt::init_bsp` first.
pub fn init_bsp() {
    // SAFETY: single-threaded boot; the boot CPU's block and TSS are used
    // by it alone.
    unsafe { init(BSP.get(), 0, gdt::bsp_tss()) };
}

/// Makes `block` this CPU's per-CPU data.
///
/// # Safety
/// `block` must stay alive and be used by this CPU only; `tss` must be this
/// CPU's TSS. Nothing on this CPU may use GS-relative addressing before.
pub unsafe fn init(block: *mut PerCpu, index: u32, tss: *mut Tss) {
    // SAFETY: forwarded to the caller; GS base MSRs exist on x86_64.
    unsafe {
        (*block).self_ptr = block as u64;
        (*block).index = u64::from(index);
        (*block).tss = tss;
        cpu::wrmsr(IA32_GS_BASE, block as u64);
        cpu::wrmsr(IA32_KERNEL_GS_BASE, 0);
        cpu::wrmsr(IA32_FS_BASE, 0);
        (*block).user_fs_base = 0;
    }
}

fn current() -> *mut PerCpu {
    let block: *mut PerCpu;
    // SAFETY: in kernel mode GS points at this CPU's `PerCpu`, whose first
    // field is its own address.
    unsafe {
        core::arch::asm!("mov {}, gs:[0]", out(reg) block, options(nostack, readonly, preserves_flags))
    };
    block
}

/// This CPU's index (0 for the boot CPU).
pub fn cpu_index() -> u32 {
    let index: u64;
    // SAFETY: as in `current`; a single load, so it cannot be torn by a
    // migration (the value read is the CPU the load ran on).
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[{off}]",
            out(reg) index,
            off = const INDEX_OFFSET,
            options(nostack, readonly, preserves_flags)
        )
    };
    index as u32
}

/// Sets the stack used when this CPU enters the kernel from user mode
/// (SYSCALL, interrupts and exceptions).
pub fn set_kernel_stack(top: u64) {
    let block = current();
    // SAFETY: only called with interrupts disabled during a context switch,
    // so no SYSCALL entry on this CPU can read the field concurrently, and
    // the block and TSS are this CPU's.
    unsafe {
        (*block).kernel_rsp = top;
        gdt::set_rsp0((*block).tss, top);
    }
}

/// Sets the client id of the thread this CPU runs (0: a kernel thread).
pub fn set_client(client: u64) {
    let block = current();
    // SAFETY: only called with interrupts disabled during a context switch;
    // the block is this CPU's.
    unsafe { (*block).client = client };
}

/// The client id of the thread running here (0: a kernel thread).
pub fn client() -> u64 {
    let raw: u64;
    // SAFETY: as in `cpu_index`: a single GS-relative load, so a migration
    // cannot tear it: whichever CPU the load runs on is running the
    // calling thread, whose id the switch to it stored there.
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[{off}]",
            out(reg) raw,
            off = const CLIENT_OFFSET,
            options(nostack, readonly, preserves_flags)
        )
    };
    raw
}

/// Sets the own block of the thread this CPU runs (`sched::switch`).
pub fn set_own(own: *const ()) {
    let block = current();
    // SAFETY: only called with interrupts disabled, during a context
    // switch or before this CPU schedules; the block is this CPU's.
    unsafe { (*block).own = own };
}

/// The own block of the thread running here (null before the scheduler
/// has one).
#[inline]
pub fn own() -> *const () {
    let own: *const ();
    // SAFETY: as in `cpu_index`: a single GS-relative load, so a migration
    // cannot tear it: whichever CPU the load runs on is running the
    // calling thread, whose block the switch to it stored there.
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[{off}]",
            out(reg) own,
            off = const OWN_OFFSET,
            options(nostack, readonly, preserves_flags)
        )
    };
    own
}

/// Sets the personality of the thread this CPU runs (its system calls'
/// dispatcher).
pub fn set_personality(personality: crate::personality::Personality) {
    let block = current();
    // SAFETY: only called with interrupts disabled during a context switch;
    // the block is this CPU's and only this CPU reads the field.
    unsafe { (*block).personality = personality.index() as u64 };
}

/// The personality of the thread this CPU runs (NT if the field holds a
/// number no personality has, which `set_personality` never writes).
pub fn personality() -> crate::personality::Personality {
    let raw: u64;
    // SAFETY: as in `cpu_index`: a single GS-relative load, so a migration
    // cannot tear it (system calls run with interrupts on): whichever CPU
    // the load runs on is running the calling thread, whose personality
    // the switch to it stored there.
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[{off}]",
            out(reg) raw,
            off = const PERSONALITY_OFFSET,
            options(nostack, readonly, preserves_flags)
        )
    };
    crate::personality::Personality::from_index(raw as usize).unwrap_or_default()
}

pub fn kernel_stack() -> u64 {
    // SAFETY: plain read of a field written only by this CPU.
    unsafe { (*current()).kernel_rsp }
}

/// The GS base user mode will see after the next `swapgs` to user.
pub fn user_gs_base() -> u64 {
    // SAFETY: reading an architected MSR has no side effects.
    unsafe { cpu::rdmsr(IA32_KERNEL_GS_BASE) }
}

/// Sets the GS base user mode will see after the next `swapgs` to user.
pub fn set_user_gs_base(base: u64) {
    // SAFETY: while in kernel mode this MSR only holds the user's GS base;
    // any value is harmless to the kernel.
    unsafe { cpu::wrmsr(IA32_KERNEL_GS_BASE, base) };
}

/// Loads the segments of a thread that runs 32-bit code (WOW64), its
/// 32-bit TEB at `teb32` as FS (`gdt::set_teb32`). Called by the context
/// switch with interrupts disabled, before `set_user_fs_base(teb32)`
/// (which then has nothing to write).
pub fn load_teb32(teb32: u32) {
    let block = current();
    // SAFETY: the block is this CPU's and its TSS is in this CPU's tables;
    // interrupts are off, so nothing else uses them meanwhile. Loading FS
    // set the FS base to `teb32`, which the cache records.
    unsafe {
        gdt::set_teb32((*block).tss, teb32);
        (*block).user_fs_base = u64::from(teb32);
    }
}

/// The FS base as user mode last set it, when user mode can set it
/// itself: never here (arch_prctl goes through the kernel, which keeps
/// the record). aarch64's TPIDR_EL0 is user mode's to write.
pub fn live_user_fs_base() -> Option<u64> {
    None
}

/// Sets the FS base user mode sees (the kernel does not use FS; a Linux
/// thread's TLS pointer). Written to the MSR only when it changes.
/// Called with interrupts disabled (a context switch, or under the
/// scheduler's lock); `base` must be canonical.
pub fn set_user_fs_base(base: u64) {
    let block = current();
    // SAFETY: the block is this CPU's and interrupts are off, so no switch
    // reads or writes the field meanwhile; IA32_FS_BASE only affects
    // FS-relative accesses, which the kernel never makes, and a canonical
    // value cannot fault.
    unsafe {
        if (*block).user_fs_base != base {
            cpu::wrmsr(IA32_FS_BASE, base);
            (*block).user_fs_base = base;
        }
    }
}

/// Loads `d` into this CPU's debug registers, for the user thread being
/// switched to. Costs nothing when neither the thread leaving nor the one
/// arriving uses them, which is every switch until a program arms one.
///
/// DR7 is cleared first: an address register written while its own bits
/// in DR7 are still set would arm an address for an instant that no
/// thread asked to watch.
///
/// What is loaded is `DebugRegs::sanitized`: the NT layer stores only
/// sanitized registers, and this keeps the processor from ever taking a
/// DR6 or DR7 it refuses (#GP), GD (a #DB at the next MOV DR) or an
/// address outside user space (a #DB in ring 0) whatever a caller hands
/// it (ARCHITECTURE "Processor state from user mode").
pub fn load_debug_regs(d: &crate::arch::x64_frames::DebugRegs) {
    let (d, _) = d.sanitized();
    let block = current();
    // SAFETY: called with interrupts disabled from a context switch, or
    // for the thread running here under the scheduler's lock, so nothing
    // on this CPU reads the field meanwhile; the block is this CPU's and
    // the debug registers are per CPU.
    unsafe {
        if (*block).debug_control == 0 && d.control == 0 {
            return;
        }
        (*block).debug_control = d.control;
        core::arch::asm!(
            "mov dr7, {zero}",
            "mov dr0, {a0}",
            "mov dr1, {a1}",
            "mov dr2, {a2}",
            "mov dr3, {a3}",
            "mov dr6, {st}",
            "mov dr7, {ct}",
            zero = in(reg) 0u64,
            a0 = in(reg) d.address[0],
            a1 = in(reg) d.address[1],
            a2 = in(reg) d.address[2],
            a3 = in(reg) d.address[3],
            st = in(reg) d.status,
            ct = in(reg) d.control,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// This CPU's DR6: which watchpoints the debug trap that just happened
/// matched. Only software clears it, so the kernel reads it into the
/// thread's record at the trap and the handler clears it there.
pub fn debug_status() -> u64 {
    let status: u64;
    // SAFETY: a read of a per-CPU register, with no memory operand.
    unsafe {
        core::arch::asm!("mov {}, dr6", out(reg) status, options(nomem, nostack, preserves_flags))
    };
    status
}
