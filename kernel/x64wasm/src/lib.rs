//! x86-64 to WebAssembly translation (ROADMAP WA milestone 6): the web
//! platform's counterpart of kernel/x64jit. A program's hot x86-64 code
//! is translated a region at a time into a WebAssembly module that the
//! page instantiates on the kernel's shared memory; whatever is not
//! translated stays the interpreter's (`x64emu`), so correctness never
//! depends on how much is covered.
//!
//! - `wasm`: the WebAssembly binary encoder.
//! - `ctx`: the translated code's ABI (the context block, the software
//!   TLB, the exit codes), and its conversions to and from `x64emu::Cpu`.
//! - `translate`: a region of x86-64 code into a module.
//! - `shoot`: the wait that closes the window of a thread still inside
//!   a block when a mapping changes.
//!
//! Safe code only; allocation is fallible (a failure is `Oom`, never a
//! panic).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod ctx;
pub mod shoot;
pub mod translate;
pub mod wasm;
