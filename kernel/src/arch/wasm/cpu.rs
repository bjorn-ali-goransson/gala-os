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

/// What CPUID reports to the NT layer: a baseline x86-64 processor (the
/// user-mode interpreter's, ROADMAP WA milestone 2): leaf 0's vendor
/// "GalaWasmCPU " and highest leaf 1; leaf 1's x87, TSC, CMOV, MMX,
/// FXSR, SSE and SSE2 (EDX) and SSE3 (ECX); nothing else.
pub fn cpuid(leaf: u32, _subleaf: u32) -> CpuidResult {
    match leaf {
        0 => CpuidResult {
            eax: 1,
            ebx: u32::from_le_bytes(*b"Gala"),
            edx: u32::from_le_bytes(*b"Wasm"),
            ecx: u32::from_le_bytes(*b"CPU "),
        },
        1 => CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: 1,
            edx: (1 << 0) | (1 << 4) | (1 << 15) | (1 << 23) | (1 << 24) | (1 << 25) | (1 << 26),
        },
        _ => CpuidResult::default(),
    }
}
