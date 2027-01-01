//! 16550-compatible UART driver (polled, transmit only).

use core::fmt;

use super::port::Port;
use crate::sync::IrqMutex;

/// I/O base of the first legacy serial port.
pub const COM1_BASE: u16 = 0x3f8;

/// The first legacy serial port, used as the kernel console.
// SAFETY: 0x3f8 is the standard COM1 UART; this is its only regular handle.
pub static COM1: IrqMutex<SerialPort> = IrqMutex::new(unsafe { SerialPort::new(COM1_BASE) });

/// Returns an extra, unsynchronized handle to COM1 for last-words output when
/// [`COM1`] may be locked (e.g. a panic while printing). Output can interleave
/// with whatever the lock holder was writing, which is acceptable while dying.
pub fn com1_emergency() -> SerialPort {
    // SAFETY: the UART is only written to, never reconfigured, through this
    // handle, so racing with the locked handle can garble text but nothing more.
    unsafe { SerialPort::new(COM1_BASE) }
}

/// Line status: the transmitter holding register is empty (with FIFOs on:
/// the transmit FIFO is).
const LSR_TRANSMIT_EMPTY: u8 = 1 << 5;
/// A 16550's transmit FIFO, and a 16750's (galavm's UART is one).
const FIFO_DEPTH: u8 = 16;
const FIFO_DEPTH_LONG: u8 = 64;
/// FIFO control: enable and clear the FIFOs, 14-byte receive threshold.
const FIFO_ENABLE: u8 = 0xc7;
/// FIFO control: 64-byte FIFOs (a 16750, with DLAB on).
const FIFO_LONG: u8 = 1 << 5;
/// The same register read says which FIFOs are on: both bits 6 and 7, and
/// bit 5 for the long ones.
const FIFOS_LONG: u8 = 0b111 << 5;
/// Line control: the divisor latch in place of the data and interrupt
/// enable registers.
const DLAB: u8 = 0x80;

pub struct SerialPort {
    data: Port<u8>,
    interrupt_enable: Port<u8>,
    fifo_control: Port<u8>,
    line_control: Port<u8>,
    modem_control: Port<u8>,
    line_status: Port<u8>,
    /// Bytes that can be written without asking the line status: a lower
    /// bound of the free FIFO space (it only grows while the UART sends).
    /// A status read per FIFO, not per byte: port I/O is the cost of the
    /// console under emulation.
    room: u8,
    /// How many bytes an empty transmitter takes: the FIFO's, once `init`
    /// enabled it (else 1: a handle that did not program the UART,
    /// `com1_emergency`).
    depth: u8,
}

impl SerialPort {
    /// # Safety
    /// `base` must be the I/O base of a 16550-compatible UART (or of nothing),
    /// and the caller must ensure only one `SerialPort` exists for it.
    pub const unsafe fn new(base: u16) -> Self {
        // SAFETY: forwarded to the caller.
        unsafe {
            Self {
                data: Port::new(base),
                interrupt_enable: Port::new(base + 1),
                fifo_control: Port::new(base + 2),
                line_control: Port::new(base + 3),
                modem_control: Port::new(base + 4),
                line_status: Port::new(base + 5),
                room: 0,
                depth: 1,
            }
        }
    }

    /// Programs the UART for 115200 baud, 8N1, FIFOs on, interrupts off.
    pub fn init(&mut self) {
        self.interrupt_enable.write(0x00);
        self.line_control.write(0x00);
        let clone = self.has_long_fifos();
        self.line_control.write(DLAB); // on: next two registers are the divisor
        self.data.write(0x01); // divisor low byte: 115200 / 1
        self.interrupt_enable.write(0x00); // divisor high byte
        // A 16750's 64-byte FIFOs are turned on with DLAB on, and only so:
        // a clone that takes the bit without says nothing of its FIFOs.
        let long = self.has_long_fifos() && !clone;
        if !long {
            self.fifo_control.write(FIFO_ENABLE);
        }
        self.line_control.write(0x03); // DLAB off, 8 data bits, no parity, 1 stop bit
        self.modem_control.write(0x03); // DTR + RTS
        self.depth = if long { FIFO_DEPTH_LONG } else { FIFO_DEPTH };
        self.room = 0;
    }

    /// Asks for 64-byte FIFOs; whether the UART says that it has them.
    fn has_long_fifos(&mut self) -> bool {
        self.fifo_control.write(FIFO_ENABLE | FIFO_LONG);
        self.fifo_control.read() & FIFOS_LONG == FIFOS_LONG
    }

    /// Writes `bytes` as they are, as many at a time as the transmitter
    /// takes, in one string write: a virtual machine leaves its hypervisor
    /// once for those, not once for each.
    pub fn write_bytes(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.room == 0 {
                self.wait_until_empty();
            }
            let (now, rest) = bytes.split_at(bytes.len().min(usize::from(self.room)));
            self.data.write_all(now);
            self.room -= now.len() as u8;
            bytes = rest;
        }
    }

    fn wait_until_empty(&mut self) {
        // Bounded spin so a missing or wedged UART cannot hang the
        // kernel.
        for _ in 0..100_000 {
            if self.line_status.read() & LSR_TRANSMIT_EMPTY != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        self.room = self.depth;
    }
}

impl fmt::Write for SerialPort {
    /// `s` with a carriage return before each newline.
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for piece in s.split_inclusive('\n') {
            match piece.strip_suffix('\n') {
                Some(line) => {
                    self.write_bytes(line.as_bytes());
                    self.write_bytes(b"\r\n");
                }
                None => self.write_bytes(piece.as_bytes()),
            }
        }
        Ok(())
    }
}
