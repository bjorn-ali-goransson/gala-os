//! The PC's legacy serial ports that programs reach (`\\.\COM2`;
//! nt::serial): their registers, for the NT layer's 16550 driver, through
//! `nt::platform`'s `SerialPorts`. COM1 (0x3f8) is the kernel's log
//! (`serial`) and is never one of them.
//!
//! Only the registers are here: what is programmed into them, and when,
//! is nt::serial's (`nt/serial/uart.rs` names them), which holds its port's
//! lock around every access, so a port's registers have one user at a
//! time. The driver polls (no interrupt is routed: ARCHITECTURE "Serial
//! ports").

use super::port::Port;

/// The ports looked for: (I/O base, DOS name, ISA interrupt). COM2 only
/// for now (QEMU's second `-serial`); COM3 and COM4 (0x3e8, 0x2e8) share
/// their interrupts with COM1 and COM2 and are rarer still.
const PORTS: [(u16, &str, u8); 1] = [(0x2f8, "COM2", 3)];

/// How many ports there may be (each is probed: `probe`).
pub fn count() -> usize {
    PORTS.len()
}

/// Port `index`'s I/O base, DOS name and ISA interrupt.
pub fn describe(index: usize) -> Option<(u16, &'static str, u8)> {
    PORTS.get(index).copied()
}

/// The scratch register (7): a byte the UART only keeps, which a port
/// with nothing behind it does not (it reads 0xff).
const SCRATCH: u16 = 7;

/// Whether a UART answers at port `index`: its scratch register keeps
/// two patterns written to it. Touches nothing else.
pub fn probe(index: usize) -> bool {
    let Some(&(base, _, _)) = PORTS.get(index) else { return false };
    [0x5a, 0xa5].iter().all(|&pattern| {
        write_reg(base, SCRATCH, pattern);
        read_reg(base, SCRATCH) == pattern
    })
}

/// Reads register `reg` (0-7) of port `index` (0 if there is no such
/// port).
pub fn read(index: usize, reg: u8) -> u8 {
    match PORTS.get(index) {
        Some(&(base, _, _)) if reg < 8 => read_reg(base, u16::from(reg)),
        _ => 0,
    }
}

/// Writes register `reg` (0-7) of port `index` (nothing if there is no
/// such port).
pub fn write(index: usize, reg: u8, value: u8) {
    if let Some(&(base, _, _)) = PORTS.get(index)
        && reg < 8
    {
        write_reg(base, u16::from(reg), value);
    }
}

fn read_reg(base: u16, reg: u16) -> u8 {
    // SAFETY: `base` is a legacy UART's I/O base from PORTS and `reg` one
    // of its eight registers: reading them changes the UART's state (a
    // received byte taken, status bits cleared) and nothing in memory.
    // nt::serial holds the port's lock around every access, so the
    // registers have one user at a time.
    unsafe { Port::<u8>::new(base + reg).read() }
}

fn write_reg(base: u16, reg: u16, value: u8) {
    // SAFETY: as `read_reg`: a UART register, which has no access to
    // memory (no DMA), under nt::serial's port lock.
    unsafe { Port::<u8>::new(base + reg).write(value) }
}
