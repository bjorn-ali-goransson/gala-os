//! The 16550's registers and the arithmetic between Windows' serial
//! settings (ntddser.h's SERIAL_LINE_CONTROL, the baud rate) and what is
//! programmed into them: the divisor latch and the line control register.
//! The register layout is the 16550's data sheet's, the one every PC UART
//! keeps; nothing here touches hardware (the driver in `super` does,
//! through `nt::platform`).

use core::fmt;

use crate::nt::status::NtStatus;

/// Receive buffer (read) and transmit holding register (write); the
/// divisor's low byte while LCR's DLAB is set.
pub const DATA: u8 = 0;
/// Interrupt enable; the divisor's high byte while DLAB is set.
pub const IER: u8 = 1;
/// FIFO control (write).
pub const FCR: u8 = 2;
/// Interrupt identification (read, at FCR's offset).
pub const IIR: u8 = 2;
pub const LCR: u8 = 3;
pub const MCR: u8 = 4;
pub const LSR: u8 = 5;
pub const MSR: u8 = 6;

pub const LCR_BREAK: u8 = 0x40;
pub const LCR_DLAB: u8 = 0x80;

/// FCR: FIFOs on, both cleared, receive trigger at 14 bytes.
pub const FCR_ON: u8 = 0xc7;
pub const FCR_CLEAR_RX: u8 = 0x02;
pub const FCR_CLEAR_TX: u8 = 0x04;

pub const MCR_DTR: u8 = 0x01;
pub const MCR_RTS: u8 = 0x02;
/// The modem control bits a program may set (SET_MODEM_CONTROL): DTR,
/// RTS, OUT1, OUT2 and loopback.
pub const MCR_SETTABLE: u8 = 0x1f;

/// LSR: a byte is waiting.
pub const LSR_DATA: u8 = 0x01;
pub const LSR_OVERRUN: u8 = 0x02;
pub const LSR_PARITY: u8 = 0x04;
pub const LSR_FRAMING: u8 = 0x08;
pub const LSR_BREAK: u8 = 0x10;
/// The transmit FIFO is empty (room for `FIFO` bytes).
pub const LSR_THR_EMPTY: u8 = 0x20;
/// Nothing left to send: the FIFO and the shift register are empty.
pub const LSR_IDLE: u8 = 0x40;
/// The line errors LSR reports (cleared by reading it).
pub const LSR_ERRORS: u8 = LSR_OVERRUN | LSR_PARITY | LSR_FRAMING | LSR_BREAK;

/// MSR: the input lines' states (the high four bits; the low four are
/// their changes since the last read).
pub const MSR_CTS: u8 = 0x10;
pub const MSR_DSR: u8 = 0x20;
pub const MSR_RI: u8 = 0x40;
pub const MSR_DCD: u8 = 0x80;
/// MSR: RI went from on to off since the last read (EV_RING).
pub const MSR_RI_ENDED: u8 = 0x04;
pub const MSR_LINES: u8 = 0xf0;

/// The transmit FIFO's depth.
pub const FIFO: usize = 16;

/// The divisor's base: a PC UART's 1.8432 MHz clock over 16.
pub const CLOCK: u32 = 115_200;

/// SERIAL_LINE_CONTROL's values (ntddser.h): StopBits STOP_BIT_1 (0),
/// STOP_BITS_1_5 (1), STOP_BITS_2 (2); Parity NO_PARITY (0), ODD (1),
/// EVEN (2), MARK (3), SPACE (4); WordLength 5 to 8.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LineControl {
    pub stop: u8,
    pub parity: u8,
    pub bits: u8,
}

impl LineControl {
    /// 8 data bits, no parity, one stop bit.
    pub const DEFAULT: LineControl = LineControl { stop: 0, parity: 0, bits: 8 };

    /// The line control register for these settings, or
    /// STATUS_INVALID_PARAMETER for what a 16550 cannot do: a word length
    /// outside 5-8, an unknown parity, one and a half stop bits with more
    /// than 5 data bits or two with 5 (the UART's one stop-bit choice is
    /// "more than one", which is 1.5 at 5 bits and 2 above).
    pub fn lcr(self) -> Result<u8, NtStatus> {
        if !(5..=8).contains(&self.bits) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let stop = match (self.stop, self.bits) {
            (0, _) => 0,
            (1, 5) | (2, 6..=8) => 0x04,
            _ => return Err(NtStatus::INVALID_PARAMETER),
        };
        let parity = match self.parity {
            0 => 0,
            1 => 0x08,
            2 => 0x18,
            3 => 0x28,
            4 => 0x38,
            _ => return Err(NtStatus::INVALID_PARAMETER),
        };
        Ok((self.bits - 5) | stop | parity)
    }

    /// The settings a line control register holds (`lcr`'s inverse).
    pub fn from_lcr(lcr: u8) -> LineControl {
        let bits = (lcr & 3) + 5;
        let stop = match (lcr & 0x04 != 0, bits) {
            (false, _) => 0,
            (true, 5) => 1,
            (true, _) => 2,
        };
        let parity = match lcr & 0x38 {
            0x08 => 1,
            0x18 => 2,
            0x28 => 3,
            0x38 => 4,
            _ => 0,
        };
        LineControl { stop, parity, bits }
    }
}

/// "8N1", "7E2", "5O1.5".
impl fmt::Display for LineControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parity =
            ["N", "O", "E", "M", "S"].get(usize::from(self.parity)).copied().unwrap_or("?");
        let stop = ["1", "1.5", "2"].get(usize::from(self.stop)).copied().unwrap_or("?");
        write!(f, "{}{parity}{stop}", self.bits)
    }
}

/// The divisor that gives `baud`, or STATUS_INVALID_PARAMETER when none
/// comes within 1% of it (above 115200, or below about 1.76 baud).
pub fn divisor(baud: u32) -> Result<u16, NtStatus> {
    if baud == 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let divisor = (u64::from(CLOCK) + u64::from(baud) / 2) / u64::from(baud);
    if divisor == 0 || divisor > 0xffff {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let actual = u64::from(CLOCK) / divisor;
    if actual.abs_diff(u64::from(baud)) * 100 > u64::from(baud) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    Ok(divisor as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_common_rates_have_exact_divisors() {
        for (baud, div) in
            [(115_200, 1), (57_600, 2), (38_400, 3), (19_200, 6), (9600, 12), (300, 384)]
        {
            assert_eq!(divisor(baud), Ok(div), "{baud}");
        }
        // 110 baud: 1047 gives 110.03, within 1%.
        assert_eq!(divisor(110), Ok(1047));
    }

    #[test]
    fn rates_no_divisor_reaches_are_refused() {
        for baud in [0, 230_400, 921_600, 100_000, 1] {
            assert_eq!(divisor(baud), Err(NtStatus::INVALID_PARAMETER), "{baud}");
        }
    }

    #[test]
    fn line_control_maps_to_the_register_and_back() {
        let cases = [
            (LineControl { stop: 0, parity: 0, bits: 8 }, 0x03),
            (LineControl { stop: 2, parity: 2, bits: 7 }, 0x1e),
            (LineControl { stop: 1, parity: 1, bits: 5 }, 0x0c),
            (LineControl { stop: 0, parity: 3, bits: 6 }, 0x29),
            (LineControl { stop: 2, parity: 4, bits: 8 }, 0x3f),
        ];
        for (lc, lcr) in cases {
            assert_eq!(lc.lcr(), Ok(lcr), "{lc}");
            assert_eq!(LineControl::from_lcr(lcr), lc);
        }
        assert_eq!(alloc::format!("{}", cases[1].0), "7E2");
    }

    #[test]
    fn what_a_16550_cannot_do_is_refused() {
        for lc in [
            LineControl { stop: 0, parity: 0, bits: 4 },
            LineControl { stop: 0, parity: 0, bits: 9 },
            LineControl { stop: 0, parity: 5, bits: 8 },
            LineControl { stop: 1, parity: 0, bits: 8 },
            LineControl { stop: 2, parity: 0, bits: 5 },
            LineControl { stop: 3, parity: 0, bits: 8 },
        ] {
            assert_eq!(lc.lcr(), Err(NtStatus::INVALID_PARAMETER), "{lc:?}");
        }
    }
}
