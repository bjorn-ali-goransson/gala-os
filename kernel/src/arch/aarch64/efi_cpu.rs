//! aarch64's side of calling UEFI's runtime services (`arch::efi`,
//! ARCHITECTURE "UEFI runtime services"), from the UEFI specification
//! (2.10, 2.3.6 AArch64 platforms: 2.3.6.1 memory types, 2.3.6.4 the
//! calling convention and what the OS must provide for a runtime call)
//! and Arm's architecture reference (TTBR0_EL1, TLB maintenance, DAIF,
//! FPCR).
//!
//! The kernel lives in TTBR1's half and user spaces in TTBR0's, so the
//! identity map is a TTBR0 root of its own (`identity_map`), loaded in
//! place of the running thread's user space for the call: the kernel's
//! code, stack and statics stay where they are. Its entries are not
//! global and tagged ASID 0, as every user space's are. The call begins
//! by dropping every TLB entry of this CPU (`tlbi vmalle1`: what TTBR0
//! held before may be the bootloader's tables, whose entries can be
//! global, which `aside1` would leave), so no earlier translation is used
//! for an identity address, and ends by dropping the ASID-0 ones (`tlbi
//! aside1`), so none of the identity map's outlives the call.
//!
//! What the specification asks of the caller, and how it is met:
//! - Runtime memory identity-mapped with the attributes its memory map
//!   says (2.3.6.1: EFI_MEMORY_UC is Device-nGnRnE, EFI_MEMORY_WB Normal
//!   write-back): `arch::efi::flags`, device memory `CacheMode::Uncached`,
//!   which is MAIR slot 3, Device-nGnRnE (`paging::MAIR`).
//! - Unaligned access allowed (SCTLR_EL1.A clear), little-endian
//!   (SCTLR_EL1.EE clear): `check`, at boot. So is SCTLR_EL1.WXN, which
//!   would make the runtime code (mapped writable, as on x86-64) never
//!   executable.
//! - At least 8 KiB of stack, 16-byte aligned: the calling thread's
//!   kernel stack (TTBR1's), as the AAPCS64 call leaves it.
//! - Interrupts at the caller's discretion: masked, PSTATE.I and F set
//!   for the call as well as the priority mask the caller's lock set, so
//!   that not even the GIC's pseudo-NMI runs kernel code inside the
//!   identity map.
//! - Floating point and SIMD may be used by the firmware: V0-V31, FPCR and
//!   FPSR hold the interrupted program's values (the kernel is
//!   soft-float), saved and restored around the call; FPCR and FPSR are 0
//!   for it (round to nearest, no traps, as at boot: "floating point
//!   traps and exceptions are disabled").
//! - Streaming SVE mode off: CPACR_EL1 traps SME and SVE for everyone
//!   (`entry`: FPEN only), so PSTATE.SM is never set.
//! - x18 is "do not use" in firmware, and AAPCS64 lets the callee clobber
//!   x0-x17 and x30, which `extern "C"` tells the compiler.

use super::paging::{self, HhdmTables};
use crate::arch::efi::InitError;
use crate::mm::paging::{Mapper, Vmsa};

/// The identity map's tables: a TTBR0 root.
pub type IdentityMap = Mapper<HhdmTables, Vmsa>;

/// SCTLR_EL1's bits the specification needs clear for a runtime call: A
/// (alignment checks), WXN (writable means never executable) and EE (big
/// endian at EL1).
const SCTLR_A: u64 = 1 << 1;
const SCTLR_WXN: u64 = 1 << 19;
const SCTLR_EE: u64 = 1 << 25;

/// Whether the processor is as a runtime call needs it (`SCTLR_*`).
pub fn check() -> Result<(), &'static str> {
    let sctlr: u64;
    // SAFETY: reads SCTLR_EL1.
    unsafe {
        core::arch::asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack, preserves_flags))
    };
    sctlr_refusal(sctlr).map_or(Ok(()), Err)
}

/// Why SCTLR_EL1 value `sctlr` does not allow a runtime call, if it does
/// not.
pub fn sctlr_refusal(sctlr: u64) -> Option<&'static str> {
    if sctlr & SCTLR_A != 0 {
        Some("SCTLR_EL1.A is set, and UEFI's runtime services need unaligned access")
    } else if sctlr & SCTLR_WXN != 0 {
        Some("SCTLR_EL1.WXN is set, which makes the firmware's runtime code not executable")
    } else if sctlr & SCTLR_EE != 0 {
        Some("SCTLR_EL1.EE is set, and UEFI's runtime services are little-endian")
    } else {
        None
    }
}

/// A new TTBR0 root for the identity map, empty.
pub fn identity_map() -> Result<IdentityMap, InitError> {
    if paging::kernel_root() == 0 {
        return Err(InitError::NotInitialized);
    }
    Mapper::new(paging::hhdm_tables(), &mut paging::alloc_table)
        .map_err(|e| InitError::Map(e.into()))
}

/// Loads the identity map rooted at `root` (ASID 0) in TTBR0_EL1 and
/// drops every TLB entry of this CPU; the root it replaced.
///
/// # Safety
/// Interrupts are masked, and `root` is the identity map's root.
unsafe fn enter_identity(root: u64) -> u64 {
    let old: u64;
    // SAFETY: forwarded to the caller; the kernel's half (TTBR1's) is
    // unchanged, so the code, stack and data in use stay mapped (their
    // entries refilled from TTBR1's tables after the invalidation).
    unsafe {
        core::arch::asm!(
            "mrs {old}, ttbr0_el1",
            "msr ttbr0_el1, {root}",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            old = out(reg) old,
            root = in(reg) root,
            options(nostack, preserves_flags)
        )
    };
    old
}

/// Loads `old` in TTBR0_EL1 again and drops this CPU's ASID-0 entries,
/// the identity map's (none global).
///
/// # Safety
/// Interrupts are masked, and `old` is what `enter_identity` returned on
/// this CPU, still alive.
unsafe fn leave_identity(old: u64) {
    // SAFETY: forwarded to the caller; the kernel's half is unchanged.
    unsafe {
        core::arch::asm!(
            "msr ttbr0_el1, {old}",
            "isb",
            "tlbi aside1, xzr",
            "dsb nsh",
            "isb",
            old = in(reg) old,
            options(nostack, preserves_flags)
        )
    };
}

/// Calls the service at physical `entry` with five arguments, in the
/// identity map rooted at `root`, and returns its EFI_STATUS. Interrupts
/// must be off (the caller's lock), and every pointer argument an
/// identity address the map has.
pub fn call(root: u64, entry: u64, args: [u64; 5]) -> u64 {
    let saved = super::xstate::save();
    let daif: u64;
    // SAFETY: reads PSTATE's masks and sets I and F (restored below); FPCR
    // and FPSR to 0, the floating-point state saved above and restored
    // below.
    unsafe {
        core::arch::asm!(
            "mrs {daif}, daif",
            "msr daifset, #3",
            // FPCR and FPSR by their encodings (the soft-float target's
            // assembler has no FP extension to name them).
            "msr S3_3_C4_C4_0, xzr",
            "msr S3_3_C4_C4_1, xzr",
            "isb",
            daif = out(reg) daif,
            options(nomem, nostack, preserves_flags)
        )
    };
    // SAFETY: interrupts are masked (PSTATE.I and F), so nothing else runs
    // on this CPU while the identity map is loaded; it is the root `init`
    // built and keeps for ever.
    let old = unsafe { enter_identity(root) };
    // SAFETY: `entry` is a variable service's entry, checked at boot to be
    // inside a runtime code region, which the map holds at its own
    // address, executable at EL1; the firmware is in physical mode
    // (SetVirtualAddressMap was never called), and every pointer passed is
    // an identity address of the bounce buffer, which is the caller's
    // under the lock. AArch64's UEFI calling convention is AAPCS64's.
    let status = unsafe {
        let f: extern "C" fn(u64, u64, u64, u64, u64) -> u64 = core::mem::transmute(entry);
        f(args[0], args[1], args[2], args[3], args[4])
    };
    // SAFETY: the root the thread ran in, loaded again (still alive: the
    // thread is this one, and it did not run anything else meanwhile).
    unsafe { leave_identity(old) };
    // SAFETY: PSTATE's masks as they were.
    unsafe {
        core::arch::asm!("msr daif, {}", in(reg) daif, options(nomem, nostack, preserves_flags))
    };
    super::xstate::restore(&saved);
    status
}
