//! What carries a port's bytes (`Transport`): a 16550 UART (`Uart`) or
//! a USB serial adapter (`Usb`: a CDC-ACM function or an FTDI FT232,
//! whose requests `usb::serial` and `usb::xhci` make of these). The
//! port's logic in `super` (the queue, the timeouts, the waits, the
//! IOCTLs, what is logged) is the same over each; a transport only
//! moves bytes, sets the line and the output lines, and reports the
//! input lines and line errors, as a 16550's registers say them (MSR's
//! and LSR's bits, `uart`'s constants).

use core::fmt;

use super::uart::{self, LineControl};
use crate::nt::platform::{self, UartIrq};
use crate::nt::status::NtStatus;
use crate::usb::serial::{self as usb, Failure, Model};

/// A port's transport.
pub trait Transport {
    /// "16550", "FTDI", "CDC-ACM".
    fn kind(&self) -> &'static str;
    /// Where it is, for the log and the state dump.
    fn describe(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result;
    /// Whether it can carry `baud` and `line` (STATUS_INVALID_PARAMETER
    /// if not).
    fn check(&self, baud: u32, line: LineControl) -> Result<(), NtStatus>;
    /// Sets the line: rate, line control, a break being sent.
    fn program(&mut self, baud: u32, line: LineControl, brk: bool) -> Result<(), NtStatus>;
    /// Sets the output lines (a 16550's MCR bits: DTR, RTS, and on a UART
    /// OUT1, OUT2, loopback).
    fn set_mcr(&mut self, mcr: u8) -> Result<(), NtStatus>;
    /// The MCR bits SET_MODEM_CONTROL may set.
    fn settable_mcr(&self) -> u8;
    /// At an open: what the transport held from before is dropped.
    fn reset(&mut self);
    /// Takes what came, at most `max` bytes: `sink(Some(byte), errors)`
    /// per byte with the line errors (LSR bits) that came with it, or
    /// `sink(None, errors)` for errors with no byte.
    fn receive(&mut self, max: usize, sink: &mut dyn FnMut(Option<u8>, u8))
    -> Result<(), NtStatus>;
    /// The input lines (MSR's high nibble) and MSR_RI_ENDED for a ring
    /// that ended since the last look.
    fn modem(&mut self) -> Result<u8, NtStatus>;
    /// How many bytes `send` takes now (0: wait).
    fn room(&mut self) -> Result<usize, NtStatus>;
    /// Sends what of `data` it takes now (at most `room`); how many.
    fn send(&mut self, data: &[u8]) -> Result<usize, NtStatus>;
    /// Whether everything sent has left.
    fn idle(&mut self) -> Result<bool, NtStatus>;
    /// Whether what was sent has been taken from the transmitter's
    /// buffer (EV_TXEMPTY: a UART's transmit FIFO empty, which is when it
    /// interrupts; the last byte may still be in its shift register).
    fn tx_empty(&mut self) -> Result<bool, NtStatus> {
        self.idle()
    }
    /// Whether its bytes in and out are signaled by an interrupt (a
    /// UART's), not found by the `serial` thread's poll (a USB
    /// adapter's, until its transfers wake the port: ROADMAP Known
    /// issues).
    fn interrupt_driven(&self) -> bool {
        false
    }
    /// Turns its interrupts on (at an open) or off (at the close).
    fn interrupts(&mut self, _on: bool) {}
    /// Drops what was received and not yet taken, and what waits to be
    /// sent, where it holds such.
    fn purge(&mut self, rx: bool, tx: bool) -> Result<(), NtStatus>;
    /// SET_FIFO_CONTROL's byte (a 16550's FCR).
    fn fifo_control(&mut self, fcr: u8) -> Result<(), NtStatus>;
    /// The most bytes a write hands over at once.
    fn chunk(&self) -> usize;
    /// COMMPROP's wSettableData: the data bits it has.
    fn data_bits(&self) -> u16;
    /// COMMPROP's wSettableStopParity: the stop bits and parities it has.
    fn stop_parity(&self) -> u16 {
        STOP_1_15_2 | PARITY_ALL
    }
    /// Whether the device is gone (a USB adapter unplugged).
    fn gone(&self) -> bool {
        false
    }
}

/// A transport's description, for format strings.
pub struct Where<'a>(pub &'a dyn Transport);

impl fmt::Display for Where<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.describe(f)
    }
}

/// DATABITS_5 to DATABITS_8.
const DATA_5_TO_8: u16 = 0x000f;
const DATA_7_8: u16 = 0x000c;
/// STOPBITS_10, STOPBITS_15, STOPBITS_20.
const STOP_1_15_2: u16 = 0x0007;
/// STOPBITS_10 and STOPBITS_20: an FTDI chip has no 1.5.
const STOP_1_2: u16 = 0x0005;
/// PARITY_NONE, ODD, EVEN, MARK, SPACE.
const PARITY_ALL: u16 = 0x1f00;

/// A 16550 at I/O `base` (the platform's UART `hw`), its ISA interrupt
/// `irq` routed as `routed` says.
pub struct Uart {
    pub hw: usize,
    pub base: u16,
    pub irq: u8,
    pub routed: UartIrq,
    /// Its interrupts are on (the port is open): MCR's OUT2, which gates
    /// a PC UART's interrupt line, is set with every MCR write.
    irq_on: bool,
    /// The modem control register as last set (without OUT2).
    mcr: u8,
}

/// What a 16550's interrupt identification register (IIR, read at
/// FCR's offset) says is pending, highest priority first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cause {
    /// A line error or break (LSR's error bits).
    Line,
    /// Received data at the FIFO's trigger level, or bytes left in it
    /// for four characters' time (the character timeout).
    Received,
    /// The transmit FIFO is empty.
    Transmit,
    /// CTS, DSR, RI or DCD changed (MSR's delta bits).
    Modem,
}

/// IER: received data, transmit FIFO empty, line status, modem status.
const IER_ALL: u8 = 0x0f;
/// MCR: OUT2, which connects a PC UART's interrupt output to its IRQ line.
pub const MCR_OUT2: u8 = 0x08;

impl Uart {
    fn rd(&self, reg: u8) -> u8 {
        platform::uart_read(self.hw, reg)
    }

    fn wr(&self, reg: u8, value: u8) {
        platform::uart_write(self.hw, reg, value)
    }

    /// A UART at port `hw`, its interrupt routed.
    pub fn new(hw: usize, base: u16, irq: u8, routed: UartIrq) -> Uart {
        Uart { hw, base, irq, routed, irq_on: false, mcr: 0 }
    }

    /// At boot: interrupts off, FIFOs on, the output lines off.
    pub fn init(&mut self, baud: u32, line: LineControl) -> Result<(), NtStatus> {
        self.wr(uart::IER, 0);
        self.program(baud, line, false)?;
        self.wr(uart::FCR, uart::FCR_ON);
        self.wr(uart::MCR, 0);
        Ok(())
    }

    /// What the UART's interrupt is for now, None when nothing is
    /// pending (IIR bit 0 set). Reading IIR clears a transmit-empty
    /// cause; the others clear when their register is read (LSR, the
    /// data, MSR).
    pub fn cause(&self) -> Option<Cause> {
        let iir = self.rd(uart::IIR);
        if iir & 1 != 0 {
            return None;
        }
        Some(match (iir >> 1) & 7 {
            0b011 => Cause::Line,
            0b010 | 0b110 => Cause::Received,
            0b001 => Cause::Transmit,
            _ => Cause::Modem,
        })
    }

    /// Drops the interrupt line and raises it again (IER off, then on):
    /// an edge-triggered line that a cause still held high gets a new
    /// edge, so a cause left over is interrupted for again.
    pub fn retrigger(&self) {
        self.wr(uart::IER, 0);
        self.wr(uart::IER, IER_ALL);
    }
}

impl Transport for Uart {
    fn kind(&self) -> &'static str {
        "16550"
    }

    fn describe(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let r = self.routed;
        write!(
            f,
            "a 16550 at I/O {:#x}, IRQ {} (GSI {}, vector {:#x}, {})",
            self.base,
            self.irq,
            r.gsi,
            r.vector,
            if r.level { "level" } else { "edge" }
        )
    }

    fn check(&self, baud: u32, line: LineControl) -> Result<(), NtStatus> {
        uart::divisor(baud)?;
        line.lcr()?;
        Ok(())
    }

    /// Programs the divisor and the line control register.
    fn program(&mut self, baud: u32, line: LineControl, brk: bool) -> Result<(), NtStatus> {
        let divisor = uart::divisor(baud)?;
        let lcr = line.lcr()? | if brk { uart::LCR_BREAK } else { 0 };
        self.wr(uart::LCR, uart::LCR_DLAB);
        self.wr(uart::DATA, divisor as u8);
        self.wr(uart::IER, (divisor >> 8) as u8);
        self.wr(uart::LCR, lcr);
        Ok(())
    }

    fn set_mcr(&mut self, mcr: u8) -> Result<(), NtStatus> {
        self.mcr = mcr;
        self.wr(uart::MCR, mcr | if self.irq_on { MCR_OUT2 } else { 0 });
        Ok(())
    }

    fn settable_mcr(&self) -> u8 {
        uart::MCR_SETTABLE
    }

    fn interrupt_driven(&self) -> bool {
        true
    }

    /// On: the I/O APIC's entry unmasked first (an edge while it is
    /// masked is lost, and the UART raises its line at once for an empty
    /// transmit FIFO), then OUT2, then IER. Off: the other way round.
    fn interrupts(&mut self, on: bool) {
        if on {
            platform::uart_irq_enable(self.hw, true);
            self.irq_on = true;
            self.wr(uart::MCR, self.mcr | MCR_OUT2);
            self.wr(uart::IER, IER_ALL);
        } else {
            self.wr(uart::IER, 0);
            self.irq_on = false;
            self.wr(uart::MCR, self.mcr);
            platform::uart_irq_enable(self.hw, false);
        }
    }

    fn reset(&mut self) {
        self.wr(uart::FCR, uart::FCR_ON);
        // Whatever the UART held from before is not this open's.
        let _ = self.rd(uart::LSR);
        let _ = self.rd(uart::DATA);
    }

    fn receive(
        &mut self,
        max: usize,
        sink: &mut dyn FnMut(Option<u8>, u8),
    ) -> Result<(), NtStatus> {
        for _ in 0..max {
            let lsr = self.rd(uart::LSR);
            let errors = lsr & uart::LSR_ERRORS;
            if lsr & uart::LSR_DATA == 0 {
                if errors != 0 {
                    sink(None, errors);
                }
                break;
            }
            sink(Some(self.rd(uart::DATA)), errors);
        }
        Ok(())
    }

    fn modem(&mut self) -> Result<u8, NtStatus> {
        Ok(self.rd(uart::MSR))
    }

    fn room(&mut self) -> Result<usize, NtStatus> {
        Ok(if self.rd(uart::LSR) & uart::LSR_THR_EMPTY != 0 { uart::FIFO } else { 0 })
    }

    fn send(&mut self, data: &[u8]) -> Result<usize, NtStatus> {
        let n = data.len().min(uart::FIFO);
        for &b in &data[..n] {
            self.wr(uart::DATA, b);
        }
        Ok(n)
    }

    fn idle(&mut self) -> Result<bool, NtStatus> {
        Ok(self.rd(uart::LSR) & uart::LSR_IDLE != 0)
    }

    fn tx_empty(&mut self) -> Result<bool, NtStatus> {
        Ok(self.rd(uart::LSR) & uart::LSR_THR_EMPTY != 0)
    }

    fn purge(&mut self, rx: bool, tx: bool) -> Result<(), NtStatus> {
        if tx {
            self.wr(uart::FCR, uart::FCR_ON | uart::FCR_CLEAR_TX);
        }
        if rx {
            self.wr(uart::FCR, uart::FCR_ON | uart::FCR_CLEAR_RX);
        }
        Ok(())
    }

    fn fifo_control(&mut self, fcr: u8) -> Result<(), NtStatus> {
        self.wr(uart::FCR, fcr);
        Ok(())
    }

    fn chunk(&self) -> usize {
        uart::FIFO
    }

    fn data_bits(&self) -> u16 {
        DATA_5_TO_8
    }
}

/// The status a request on a USB adapter that is gone answers:
/// STATUS_INVALID_DEVICE_STATE (ERROR_BAD_COMMAND). Microsoft documents
/// none for a serial port whose device was removed; this is what
/// programs on Windows report for a USB serial port unplugged under them
/// (pyserial's "The device does not recognize the command"), not yet
/// checked on a Windows machine here (ROADMAP SER).
pub const GONE: NtStatus = NtStatus::INVALID_DEVICE_STATE;

/// A USB serial adapter (`usb::serial`): `id` is the USB device's (one
/// plugged in again is another).
pub struct Usb {
    pub id: u32,
    pub model: Model,
    pub port: u8,
    pub vendor: u16,
    pub product: u16,
    /// The input lines as the last receive said them, and a ring since.
    lines: u8,
    ring: bool,
    /// DTR and RTS as last set (a change is a request).
    mcr: Option<u8>,
    gone: bool,
}

impl Usb {
    pub fn new(info: &usb::Info) -> Usb {
        Usb {
            id: info.id,
            model: info.model,
            port: info.port,
            vendor: info.vendor,
            product: info.product,
            lines: 0,
            ring: false,
            mcr: None,
            gone: false,
        }
    }

    /// The adapter's answer as a status; a gone adapter stays gone.
    fn status<T>(&mut self, r: Result<T, Failure>) -> Result<T, NtStatus> {
        r.map_err(|f| match f {
            Failure::Gone => {
                self.gone = true;
                GONE
            }
            Failure::Unsupported => NtStatus::INVALID_PARAMETER,
            Failure::Refused => NtStatus::IO_DEVICE_ERROR,
        })
    }

    fn line(baud: u32, line: LineControl, brk: bool) -> usb::Line {
        usb::Line { baud, bits: line.bits, parity: line.parity, stop: line.stop, brk }
    }

    /// Marks it gone (the USB device was unplugged).
    pub fn set_gone(&mut self) {
        self.gone = true;
    }
}

impl Transport for Usb {
    fn kind(&self) -> &'static str {
        self.model.name()
    }

    fn describe(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} on USB port {} ({:04x}:{:04x}, device {})",
            self.model.name(),
            self.port,
            self.vendor,
            self.product,
            self.id
        )
    }

    fn check(&self, baud: u32, line: LineControl) -> Result<(), NtStatus> {
        usb::check(self.model, &Self::line(baud, line, false))
            .map_err(|_| NtStatus::INVALID_PARAMETER)
    }

    fn program(&mut self, baud: u32, line: LineControl, brk: bool) -> Result<(), NtStatus> {
        if self.gone {
            return Err(GONE);
        }
        let r = platform::usb_serial_line(self.id, &Self::line(baud, line, brk));
        self.status(r)
    }

    fn set_mcr(&mut self, mcr: u8) -> Result<(), NtStatus> {
        if self.gone {
            return Err(GONE);
        }
        let lines = mcr & (uart::MCR_DTR | uart::MCR_RTS);
        if self.mcr == Some(lines) {
            return Ok(());
        }
        let r = platform::usb_serial_modem(
            self.id,
            lines & uart::MCR_DTR != 0,
            lines & uart::MCR_RTS != 0,
        );
        self.status(r)?;
        self.mcr = Some(lines);
        Ok(())
    }

    fn settable_mcr(&self) -> u8 {
        uart::MCR_DTR | uart::MCR_RTS
    }

    fn reset(&mut self) {
        // What came while the port was closed is not this open's.
        let r = platform::usb_serial_purge(self.id, true, false);
        let _ = self.status(r);
        self.ring = false;
    }

    fn receive(
        &mut self,
        max: usize,
        sink: &mut dyn FnMut(Option<u8>, u8),
    ) -> Result<(), NtStatus> {
        if self.gone {
            return Err(GONE);
        }
        let mut buf = [0u8; 256];
        let want = max.min(buf.len());
        let r = platform::usb_serial_receive(self.id, &mut buf[..want]);
        let got = self.status(r)?;
        self.lines = got.lines & uart::MSR_LINES;
        self.ring |= got.ring;
        if got.errors != 0 {
            sink(None, got.errors & uart::LSR_ERRORS);
        }
        for &b in &buf[..got.len.min(want)] {
            sink(Some(b), 0);
        }
        Ok(())
    }

    fn modem(&mut self) -> Result<u8, NtStatus> {
        if self.gone {
            return Err(GONE);
        }
        let ring = core::mem::take(&mut self.ring);
        Ok(self.lines | if ring { uart::MSR_RI_ENDED } else { 0 })
    }

    fn room(&mut self) -> Result<usize, NtStatus> {
        if self.gone { Err(GONE) } else { Ok(self.chunk()) }
    }

    fn send(&mut self, data: &[u8]) -> Result<usize, NtStatus> {
        let r = platform::usb_serial_send(self.id, data);
        self.status(r)
    }

    fn idle(&mut self) -> Result<bool, NtStatus> {
        let r = platform::usb_serial_tx_idle(self.id);
        self.status(r)
    }

    fn purge(&mut self, rx: bool, tx: bool) -> Result<(), NtStatus> {
        let r = platform::usb_serial_purge(self.id, rx, tx);
        self.status(r)
    }

    fn fifo_control(&mut self, _fcr: u8) -> Result<(), NtStatus> {
        // An adapter's buffers are its own: nothing to set.
        if self.gone { Err(GONE) } else { Ok(()) }
    }

    fn chunk(&self) -> usize {
        256
    }

    fn data_bits(&self) -> u16 {
        match self.model {
            Model::Acm => DATA_5_TO_8,
            Model::Ftdi => DATA_7_8,
        }
    }

    fn stop_parity(&self) -> u16 {
        match self.model {
            Model::Acm => STOP_1_15_2 | PARITY_ALL,
            Model::Ftdi => STOP_1_2 | PARITY_ALL,
        }
    }

    fn gone(&self) -> bool {
        self.gone
    }
}
