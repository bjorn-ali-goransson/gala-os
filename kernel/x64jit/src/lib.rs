//! x86-64 to ARM64 translation (ROADMAP XT step 2; ARCHITECTURE "The x64
//! JIT on ARM64"): an x64 program's code on the aarch64 kernel,
//! translated a block at a time into ARM64 code that runs at EL0.
//!
//! - `a64`: the A64 encoder (the Arm ARM's encodings), and `Asm`, which
//!   writes into a caller's buffer.
//! - `golden`: the encoder's reference words.
//!
//! Safe code only, no allocation: the platform owns the buffers
//! (kernel/src/arch/aarch64/x64).

#![no_std]
#![forbid(unsafe_code)]

pub mod a64;
pub mod golden;
