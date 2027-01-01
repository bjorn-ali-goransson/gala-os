//! QEMU's `mps2-an505` (Arm's application note AN505: a Cortex-M33 on an
//! MPS2+ board), used through its secure addresses, as it boots.

use super::{read, systick, write};
use core::arch::asm;

/// UART0, a CMSDK APB UART (Arm's Cortex-M System Design Kit manual): its
/// secure alias.
const UART: usize = 0x5020_0000;
const DATA: usize = UART;
const STATE: usize = UART + 0x04;
const CTRL: usize = UART + 0x08;
const BAUDDIV: usize = UART + 0x10;
const TX_FULL: u32 = 1;
const TX_ENABLE: u32 = 1;

/// The processor's clock: 20 MHz.
const CYCLES_PER_100_NS: u32 = 2;

pub fn init() {
    write(BAUDDIV, 16); // the least it takes
    write(CTRL, TX_ENABLE);
    systick::start(CYCLES_PER_100_NS);
}

pub fn write_byte(byte: u8) {
    while read(STATE) & TX_FULL != 0 {}
    write(DATA, byte.into());
}

/// Nobody types in QEMU.
pub fn read_byte() -> Option<u8> {
    None
}

pub fn now() -> u64 {
    systick::now()
}

pub fn idle(until: Option<u64>) {
    systick::idle(until);
}

/// The argument QEMU was given for the program (`-semihosting-config
/// arg=`): semihosting's SYS_GET_CMDLINE.
pub fn argument(line: &mut [u8; 32]) -> Option<&str> {
    const SYS_GET_CMDLINE: u32 = 0x15;
    let mut block = [line.as_mut_ptr() as usize, line.len()];
    let failed: u32;
    // SAFETY: semihosting's call instruction; the host writes the line and
    // a zero to the buffer, no more than its length, and the line's length
    // to the block's second word.
    unsafe {
        asm!("bkpt 0xab", inout("r0") SYS_GET_CMDLINE => failed, in("r1") block.as_mut_ptr());
    }
    let line = line.get(..block[1]).filter(|_| failed == 0)?;
    core::str::from_utf8(line).ok()
}

/// Ends QEMU with exit status 0 or 1: semihosting's SYS_EXIT_EXTENDED
/// (Arm's "Semihosting for AArch32 and AArch64").
pub fn exit(ok: bool) -> ! {
    const SYS_EXIT_EXTENDED: u32 = 0x20;
    const APPLICATION_EXIT: u32 = 0x2_0026;
    let block = [APPLICATION_EXIT, u32::from(!ok)];
    loop {
        // SAFETY: semihosting's call instruction; the host reads the two
        // words at r1, which live until it returns, and ends the machine.
        unsafe {
            asm!("bkpt 0xab", inout("r0") SYS_EXIT_EXTENDED => _, in("r1") block.as_ptr());
        }
    }
}
