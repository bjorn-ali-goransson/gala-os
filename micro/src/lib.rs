//! gala micro: the NT system call layer in a microcontroller's memory
//! (docs/GALA_MICRO.md). One program at a time, its x86-64 code run by
//! `x64emu`, its memory translated in software: a program reaches nothing
//! of the kernel's although the chip has no MMU. Programs stay in flash;
//! only the pages they write take RAM.
//!
//! - `mem`: the program's address space.
//! - `pe`: the program's file.
//! - `kernel`: threads, objects, waits and the system calls. Its parts:
//!   `ntdll` (the second image, where a program that has one starts),
//!   `exception`, `apc`, `context` and `sync` (mutants, semaphores, timers
//!   and names).

#![no_std]
#![forbid(unsafe_code)]

pub mod kernel;
pub mod mem;
pub mod pe;

/// The pages of 4 KiB a board of 520 KB gives its program (the linker
/// refuses a build where they do not fit).
pub const BOARD_PAGES: usize = 112;
