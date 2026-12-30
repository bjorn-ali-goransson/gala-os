//! gala micro: the NT system call layer in a microcontroller's memory
//! (docs/GALA_MICRO.md). One program at a time, its x86-64 code run by
//! `x64emu`, its memory translated in software: a program reaches nothing
//! of the kernel's although the chip has no MMU. Programs stay in flash;
//! only the pages they write take RAM.
//!
//! - `mem`: the program's address space.
//! - `pe`: the program's file.
//! - `kernel`: threads, objects, waits and the system calls.
//! - `linux`, `elf`: the same for an unmodified static Linux program.
//! - `store`: the few files programs see.
//! - `tty`: the console as a terminal; `script`: keys typed by the clock.

#![no_std]
#![forbid(unsafe_code)]

pub mod elf;
pub mod kernel;
pub mod linux;
pub mod mem;
pub mod pe;
pub mod script;
pub mod store;
pub mod tty;

/// The pages of 4 KiB a board of 520 KB gives its program (the linker
/// refuses a build where they do not fit).
pub const BOARD_PAGES: usize = 112;

/// The console a program sees.
pub const COLUMNS: u16 = 80;
pub const ROWS: u16 = 24;
