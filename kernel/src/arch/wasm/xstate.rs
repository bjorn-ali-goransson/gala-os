//! The x87/SSE/AVX state: x86-64's layout and value (`x64_frames`). The
//! guest's registers are not a processor's here: what the kernel's paths
//! would save and load does not run (the web platform's `UserEntry` keeps
//! a thread's state).

use super::unported;
pub use crate::arch::x64_frames::xstate::{
    AVX, AVX512, COMPONENTS, HEADER_SIZE, HI16_ZMM, LEGACY, LEGACY_SIZE, MAX_SIZE, OPMASK, SSE,
    SUPPORTED, X87, XState, ZMM_HI256, size_of,
};

/// The components a guest thread has: x87 and SSE (the user-mode
/// interpreter's, ROADMAP WA milestone 2, which may add AVX).
pub fn enabled() -> u64 {
    LEGACY
}

pub fn size() -> usize {
    size_of(enabled())
}

/// What of `offered` is used: x87 and SSE.
pub fn usable(offered: u64) -> u64 {
    offered & LEGACY
}

pub fn save() -> XState {
    unported("xstate::save")
}

pub fn restore(_state: &XState) {
    unported("xstate::restore")
}

pub fn set_mxcsr(_value: u32) {
    unported("xstate::set_mxcsr")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMemory;
