//! The flash, twice as fast as the boot ROM leaves it.
//!
//! What is neither in RAM nor in the 16 KB cache is read 8 bytes at a time
//! over the serial bus (QMI). The boot ROM leaves it safe for any chip:
//! quad I/O, at a third of clk_sys, each read with its command: 36 clocks, 108
//! cycles. The Winbond W25Q32RV on a Pico 2 is good for 133 MHz and can
//! stay in quad I/O ("continuous read"), which saves the command: 28
//! clocks at half of clk_sys (72 or 75 MHz), 56 cycles.
//!
//! The values and their order are the pico-sdk's for this board
//! (boot2_w25q080.S, THIRD_PARTY.md). The boot ROM takes the flash out of
//! continuous read when it starts again.

use crate::board::{read, write};
use core::arch::asm;

const PADS_QSPI: usize = 0x4004_0000;
const QMI: usize = 0x400d_0000;
const TIMING: usize = QMI + 0x0c;
const FORMAT: usize = QMI + 0x10;
const COMMAND: usize = QMI + 0x14;
const CLEAR: usize = 0x3000;

/// clk_sys / 2, the answer taken two half cycles later, and the flash
/// left selected for 64 cycles, for a read that goes on where the last one
/// ended.
const FAST: u32 = 1 << 30 | 2 << 8 | 2;
/// A command of 8 bits on one wire, then on four: the address, 8 bits that
/// say whether a command follows next time, 16 of waiting, the data.
const QUAD_IO: u32 = 1 << 12 | 2 << 2 | 2 << 4 | 2 << 6 | 2 << 8 | 2 << 14 | 4 << 16;
const PREFIX: u32 = 1 << 12;
const READ: u32 = 0xeb;
const CONTINUE: u32 = 0xa0 << 8;

/// The flash past the cache.
const UNCACHED: usize = 0x1400_0000;

/// Makes it fast, or leaves it as it is and says why. Before the second
/// processor and any interrupt.
pub fn start() -> Result<(), &'static str> {
    // Quad I/O works on this board only if the boot ROM got it to work:
    // whether the flash is set up for it is not ours to change.
    if read(COMMAND) & 0xff != READ || read(FORMAT) >> 8 & 3 != 2 {
        return Err("the boot ROM does not read it as quad I/O");
    }
    if faster() { Ok(()) } else { Err("it reads wrongly at half of clk_sys") }
}

/// In RAM (`.data`), with all it calls inline: the flash cannot be read
/// between the steps.
#[unsafe(link_section = ".data.flash")]
#[inline(never)]
fn faster() -> bool {
    let sum = || (0..64).fold(0u32, |sum, n| sum.rotate_left(1) ^ read(UNCACHED + 4 * n));
    let settled = || {
        // SAFETY: waits for the writes before it, and drops what was
        // fetched ahead.
        unsafe { asm!("dsb", "isb") }
    };
    let before = sum();
    let timing = read(TIMING);

    // The clock's pad: 8 mA and a fast edge; the data's without hysteresis,
    // which delays them.
    write(PADS_QSPI + 0x04, 2 << 4 | 1);
    for pad in 0..4 {
        write(PADS_QSPI + CLEAR + 0x08 + 4 * pad, 1 << 1);
    }
    write(TIMING, FAST);
    settled();
    // Still in the boot ROM's format: from here there is a way back.
    if sum() != before {
        write(TIMING, timing);
        settled();
        return false;
    }
    if read(FORMAT) & PREFIX == 0 {
        // It is in continuous read already.
        return true;
    }
    write(COMMAND, CONTINUE | READ);
    settled();
    read(UNCACHED);
    write(FORMAT, QUAD_IO & !PREFIX);
    settled();
    true
}
