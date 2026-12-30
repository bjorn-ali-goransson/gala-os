//! gala micro: the NT system call layer in a microcontroller's memory
//! (docs/GALA_MICRO.md). One program at a time, its x86-64 code run by
//! `x64emu`, its memory translated in software: a program reaches nothing
//! of the kernel's although the chip has no MMU. Programs stay in flash;
//! only the pages they write take RAM.
//!
//! - `mem`: the program's address space.
//! - `pe`: the program's file.
//! - `kernel`: threads, objects, waits and the system calls.
//! - `bar`: the terminal's last row, which always shows the free RAM.
//! - `cdc`: the console as a serial port on a USB cable.

#![no_std]
#![forbid(unsafe_code)]

pub mod bar;
pub mod cdc;
pub mod kernel;
pub mod mem;
pub mod pe;

/// The pages of 4 KiB a board of 520 KB gives its program (the linker
/// refuses a build where they, or the stack that is left, do not fit). The
/// RP2350 gives 12 of them for the interpreter's inner loop, which its
/// flash is too slow for (micro/rp2350/hot.ld).
pub const BOARD_PAGES: usize = if cfg!(feature = "rp2350") { 110 } else { 123 };

/// The terminal a program sees; the row below is the status bar's (`bar`).
pub const COLUMNS: usize = 80;
pub const ROWS: usize = 24;
