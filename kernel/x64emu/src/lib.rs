//! gala's x86-64 user-mode interpreter (ROADMAP WA milestone 2, XT step
//! 1; ARCHITECTURE "The x86-64 interpreter"): it runs a program's x86-64
//! code where the processor cannot (the web platform) or should not
//! (gala-um's `--interp`, its test bed). Correctness first: one
//! instruction at a time, decoded each time it runs.
//!
//! - `decode`: an instruction's length and parts (SDM Vol. 2 App. A).
//! - `exec`, `sse`, `x87`: what each instruction does; `fp`, IEEE
//!   arithmetic as SSE does it.
//! - `fast`: the short way through the common instructions, for a platform
//!   that keeps their decoded forms (`Local`; a microcontroller).
//! - `flags`: RFLAGS, computed lazily.
//! - `cpu`: the processor's state, the `Bus` to memory, how a run ends.
//! - `cpuid`: the one profile the guest sees.
//!
//! Safe code only, no allocation: the platform owns the `Cpu` and the
//! memory (kernel/src/arch/x64_interp.rs).

#![no_std]
#![forbid(unsafe_code)]

pub mod cpu;
pub mod cpuid;
pub mod decode;
pub mod double;
pub mod exec;
pub mod fast;
pub mod flags;
/// Public for the x64 JIT's tests, whose AArch64 simulator models the
/// processor's floating point with it (kernel/x64jit/tests/sim).
pub mod fp;
mod fp80;
mod fp80t;
pub mod single;
mod sse;
pub mod vector;
mod x87;

pub use cpu::{Bus, Cpu, Exit, MemFault, Stats};
pub use exec::run;
pub use fast::{Cache, Decoded, Local, run_local};
