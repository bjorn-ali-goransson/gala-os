//! x86-64's side of calling UEFI's runtime services (`arch::efi`,
//! ARCHITECTURE "UEFI runtime services"): the identity map is a page
//! table of its own whose upper half is the kernel's, as every address
//! space's is, loaded in CR3 for the call; the call is the x64 UEFI
//! calling convention (`efiapi`, UEFI 2.3.4: long mode, an identity
//! mapping of the memory the firmware uses).
//!
//! A call (`call`): interrupts off (the caller's lock), the user's
//! x87/SSE/AVX state saved (the kernel is soft-float, so the registers
//! hold the interrupted program's, and the firmware's calling convention
//! lets it clobber them) and the x87 and MXCSR set as the specification
//! wants them, the table loaded, the service called, the caller's table
//! loaded again and its state restored.

use core::arch::asm;

use super::cpu;
use super::paging::{self, HhdmTables};
use crate::arch::efi::InitError;
use crate::mm::frame::Frame;
use crate::mm::paging::Mapper;

/// The identity map's tables.
pub type IdentityMap = Mapper<HhdmTables>;

/// Nothing to check: long mode with paging is how the kernel runs.
pub fn check() -> Result<(), &'static str> {
    Ok(())
}

/// A new table for the identity map: the kernel's upper half shared, the
/// lower half empty.
pub fn identity_map() -> Result<IdentityMap, InitError> {
    let kernel = paging::kernel_root();
    if kernel == 0 {
        return Err(InitError::NotInitialized);
    }
    Mapper::new_sharing_kernel_half(
        paging::hhdm_tables(),
        Frame::containing(kernel),
        &mut paging::alloc_table,
    )
    .map_err(|e| InitError::Map(e.into()))
}

/// Calls the service at physical `entry` with five arguments, in the
/// identity map rooted at `root`, and returns its EFI_STATUS. Interrupts
/// must be off (the lock's), and every pointer argument an identity
/// address the map has.
pub fn call(root: u64, entry: u64, args: [u64; 5]) -> u64 {
    let saved = super::xstate::save();
    // The x87 control word 0x037f (FNINIT's) and MXCSR 0x1f80, as UEFI
    // (2.3.4) says a service is entered.
    let mxcsr: u32 = 0x1f80;
    // SAFETY: FNINIT and LDMXCSR change only the floating-point state,
    // which was saved above and is restored below.
    unsafe {
        asm!("fninit", "ldmxcsr [{}]", in(reg) &mxcsr, options(nostack, readonly));
    }
    let old = cpu::read_cr3();
    // SAFETY: `root`'s upper half is the kernel's own, so the code, the
    // stack and the statics in use stay mapped where they are; interrupts
    // are off, so nothing else runs on this CPU in the identity map.
    unsafe { asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) };
    // SAFETY: `entry` is a variable service's entry, checked at boot to be
    // inside a runtime code region, which the map holds at its own
    // address; the firmware is in physical mode (SetVirtualAddressMap was
    // never called), and every pointer passed is an identity address of
    // the bounce buffer, which is the caller's under the lock.
    let status = unsafe {
        let f: extern "efiapi" fn(u64, u64, u64, u64, u64) -> u64 = core::mem::transmute(entry);
        f(args[0], args[1], args[2], args[3], args[4])
    };
    // SAFETY: the table the caller ran in, loaded again: its kernel half
    // is the same, and the identity map's entries (none global) go with
    // the reload.
    unsafe { asm!("mov cr3, {}", in(reg) old, options(nostack, preserves_flags)) };
    super::xstate::restore(&saved);
    status
}
