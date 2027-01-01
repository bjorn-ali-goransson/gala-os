//! gala micro: the NT system call layer in a microcontroller's memory
//! (docs/GALA_MICRO.md). One program at a time, its x86-64 code run by
//! `x64emu`, its memory translated in software: a program reaches nothing
//! of the kernel's although the chip has no MMU. Programs stay in flash;
//! only the pages they write take RAM.
//!
//! - `mem`: the program's address space.
//! - `jit`: its code translated for the processor (`x64thumb`).
//! - `pe`: the program's file.
//! - `kernel`: threads, objects, waits and the system calls. Its parts:
//!   `file` (drive C:), `section`, `names` (named objects), `info` (the
//!   information classes), `sync` (mutants, semaphores, timers), `ntdll`
//!   (where a program that has one starts), `exception`, `apc` and `context`.
//! - `linux`, `elf`: the same for an unmodified static Linux program.
//! - `store`: the few files programs see.
//! - `tty`: the console as a terminal; `script`: keys typed by the clock;
//!   `demo`: which ones; `show`: a program's run and the demonstration's
//!   scenes, for the board and the browser alike.
//! - `bar`: the terminal's last row, which always shows the free RAM.
//! - `ble`: a Bluetooth keyboard, from the radio's packets to typed bytes.
//! - `cdc`: the console as a serial port on a USB cable.
//! - `vt`, `dvi`, `font`: the console on a monitor of the board's own: the
//!   terminal, the picture's lines and its characters.
//! - `gfx`, `picture`: with the feature `graphics`, what programs with
//!   windows draw, in tiles instead of a frame buffer.

#![no_std]
#![forbid(unsafe_code)]

pub mod bar;
pub mod ble;
pub mod cdc;
pub mod demo;
pub mod dvi;
pub mod elf;
pub mod font;
pub mod gfx;
pub mod jit;
pub mod kernel;
pub mod linux;
pub mod mem;
pub mod pe;
pub mod picture;
#[cfg(feature = "graphics")]
pub mod pointer;
pub mod script;
pub mod show;
pub mod store;
#[cfg(feature = "graphics")]
pub mod title;
pub mod tty;
pub mod vt;

/// The pages of 4 KiB a board of 520 KB gives its program (the linker
/// refuses a build where they, or the stack that is left, do not fit): those
/// the cache of decoded instructions (`mem::CACHED`) and the translator
/// (`jit::Jit`) leave. The RP2350
/// gives 10 more for the interpreter's inner loop, which its flash is too
/// slow for (micro/rp2350/hot.ld), and 4 for a monitor (`vt`, `dvi`): its
/// text, its font, two lines of its picture and what draws them. A
/// Bluetooth keyboard (`ble`) takes one.
pub const BOARD_PAGES: usize = (if cfg!(feature = "rp2350") { 113 } else { 123 })
    - (if cfg!(feature = "dvi") { 4 } else { 0 })
    - (if cfg!(feature = "bluetooth") { 1 } else { 0 })
    - (size_of::<mem::CodeCache>() + size_of::<jit::Jit>()).div_ceil(mem::PAGE);

/// The terminal a program sees; the row below is the status bar's (`bar`).
pub const COLUMNS: usize = 80;
pub const ROWS: usize = 24;
