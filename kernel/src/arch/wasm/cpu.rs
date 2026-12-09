//! The processor (stub): interrupt masking (DAIF), the cycle counter
//! (CNTVCT_EL0) and the random generator (RNDR), none of them read yet.

use super::unported;

pub fn halt_forever() -> ! {
    unported("cpu::halt_forever")
}

pub fn interrupts_enabled() -> bool {
    false
}

/// Masks interrupts; whether they were enabled.
pub fn disable_interrupts() -> bool {
    false
}

pub fn enable_interrupts() {
    unported("cpu::enable_interrupts")
}

pub fn enable_interrupts_and_halt() {
    unported("cpu::enable_interrupts_and_halt")
}

/// Called by `IrqMutex` while it spins for a held lock.
pub fn lock_contended() {}

/// The free-running counter the clock reads (CNTVCT_EL0).
pub fn cycles() -> u64 {
    0
}

/// One random word from the processor's generator (RNDR).
pub fn hw_random() -> Option<u64> {
    None
}

/// CPUID's answer for the guest (x86-64, `guest_x64`).
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuidResult {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// What CPUID reports to the NT layer: the x86-64 interpreter's single
/// processor profile (`x64emu::cpuid`, ROADMAP WA milestone 2).
pub fn cpuid(leaf: u32, subleaf: u32) -> CpuidResult {
    let (eax, ebx, ecx, edx) = x64emu::cpuid::query(leaf, subleaf);
    CpuidResult { eax, ebx, ecx, edx }
}
