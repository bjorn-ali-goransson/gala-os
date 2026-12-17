//! USB serial adapters, the class side: what a CDC-ACM function (the
//! USB-IF's CDC 1.2 and its PSTN 1.2 subclass, Abstract Control Model)
//! and an FTDI FT232 (FTDI's application notes AN232B-04 and AN232B-05)
//! look like in their descriptors, the requests that set their line
//! (rate, data bits, parity, stop bits, break) and their DTR and RTS, and
//! how each says its modem lines and line errors (ACM: the SERIAL_STATE
//! notification; FTDI: two status bytes at the start of every packet in).
//! The controller side (the endpoints, the transfers) is `xhci`'s, the
//! port a program opens is `nt::serial`'s. ARCHITECTURE "Serial ports".
//!
//! **The interface to `nt::serial` speaks a 16550's bits**: the modem
//! lines as its MSR's high nibble (`CTS`, `DSR`, `RI`, `DCD`), the line
//! errors as its LSR's (`OVERRUN`, `PARITY`, `FRAMING`, `BREAK`), and the
//! line's settings as Windows' SERIAL_LINE_CONTROL numbers them (which
//! both ACM's line coding and FTDI's data request number the same way).

use super::cdc::{Bulk, Interrupt};

/// The modem lines, as a 16550's MSR has them.
pub const CTS: u8 = 0x10;
pub const DSR: u8 = 0x20;
pub const RI: u8 = 0x40;
pub const DCD: u8 = 0x80;
/// The line errors, as a 16550's LSR has them.
pub const OVERRUN: u8 = 0x02;
pub const PARITY: u8 = 0x04;
pub const FRAMING: u8 = 0x08;
pub const BREAK: u8 = 0x10;

/// The adapter kinds gala drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    /// A CDC-ACM function (most microcontroller boards).
    Acm,
    /// An FTDI FT232 (FT232AM/BM/R, FT-X): QEMU's usb-serial.
    Ftdi,
}

impl Model {
    pub fn name(self) -> &'static str {
        match self {
            Model::Acm => "CDC-ACM",
            Model::Ftdi => "FTDI",
        }
    }
}

/// What a configuration says of a serial function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Function {
    pub model: Model,
    pub configuration: u8,
    /// The interface the class (ACM) or vendor (FTDI) requests name.
    pub control: u8,
    /// The interface with the bulk endpoints and its alternate setting.
    pub data: u8,
    pub data_alt: u8,
    pub bulk_in: Bulk,
    pub bulk_out: Bulk,
    /// ACM: the communications interface's notification endpoint
    /// (SERIAL_STATE comes there), if it has one.
    pub notify: Option<Interrupt>,
    /// ACM: the ACM functional descriptor's bmCapabilities (D1: line
    /// coding, control line state and SERIAL_STATE; D2: SEND_BREAK).
    pub capabilities: u8,
}

/// The ACM capability bits (PSTN 1.2, table 4).
pub const ACM_LINE: u8 = 0x02;
pub const ACM_BREAK: u8 = 0x04;

const DESC_CONFIGURATION: u8 = 2;
const DESC_INTERFACE: u8 = 4;
const DESC_ENDPOINT: u8 = 5;
const DESC_CS_INTERFACE: u8 = 0x24;
const CLASS_COMM: u8 = 0x02;
const CLASS_DATA: u8 = 0x0a;
const CLASS_VENDOR: u8 = 0xff;
const SUBCLASS_ACM: u8 = 0x02;
const CS_ACM: u8 = 0x02;
const CS_UNION: u8 = 0x06;

/// The bulk endpoints of the interface (number, alternate setting) the
/// descriptors that follow `at` describe, until the next interface.
fn bulk_pair(desc: &[u8], mut at: usize) -> (Option<Bulk>, Option<Bulk>) {
    let (mut bulk_in, mut bulk_out) = (None, None);
    while at + 2 <= desc.len() {
        let len = desc[at] as usize;
        if len < 2 || at + len > desc.len() {
            break;
        }
        let d = &desc[at..at + len];
        if d[1] == DESC_INTERFACE {
            break;
        }
        if d[1] == DESC_ENDPOINT && len >= 7 && d[3] & 3 == 2 {
            let bulk = Bulk { address: d[2], mps: u16::from_le_bytes([d[4], d[5]]) & 0x7ff };
            if d[2] & 0x80 != 0 {
                bulk_in.get_or_insert(bulk);
            } else {
                bulk_out.get_or_insert(bulk);
            }
        }
        at += len;
    }
    (bulk_in, bulk_out)
}

/// The descriptors of one configuration as (offset, descriptor) pairs.
fn walk(desc: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut at = 0;
    core::iter::from_fn(move || {
        if at + 2 > desc.len() {
            return None;
        }
        let len = desc[at] as usize;
        if len < 2 || at + len > desc.len() {
            return None;
        }
        let here = at;
        at += len;
        Some((here, &desc[here..here + len]))
    })
}

/// Finds a CDC-ACM function in one configuration descriptor (its whole
/// `wTotalLength`): a communications interface of the ACM subclass, its
/// union naming the data interface, the ACM functional descriptor, the
/// notification endpoint, and the data interface's first alternate
/// setting with a bulk IN and a bulk OUT endpoint. None if any part
/// (but the notification endpoint) is missing.
pub fn find_acm(desc: &[u8]) -> Option<Function> {
    let mut configuration = None;
    let mut comm = None;
    let mut data = None;
    let mut capabilities = 0;
    let mut notify = None;
    let mut current: Option<(u8, u8, u8)> = None;
    let mut found: Option<(u8, Bulk, Bulk)> = None;
    for (at, d) in walk(desc) {
        match d[1] {
            DESC_CONFIGURATION if d.len() >= 9 => configuration = Some(d[5]),
            DESC_INTERFACE if d.len() >= 9 => {
                let (number, alt, class, subclass) = (d[2], d[3], d[5], d[6]);
                current = Some((number, alt, class));
                if class == CLASS_COMM && subclass == SUBCLASS_ACM && comm.is_none() {
                    comm = Some(number);
                }
                if class == CLASS_DATA
                    && Some(number) == data
                    && found.is_none()
                    && let (Some(i), Some(o)) = bulk_pair(desc, at + d.len())
                {
                    found = Some((alt, i, o));
                }
            }
            DESC_CS_INTERFACE if d.len() >= 3 => {
                let in_comm = matches!(current, Some((n, _, _)) if Some(n) == comm);
                match d[2] {
                    CS_UNION if in_comm && d.len() >= 5 => data = Some(d[4]),
                    CS_ACM if in_comm && d.len() >= 4 => capabilities = d[3],
                    _ => {}
                }
            }
            DESC_ENDPOINT if d.len() >= 7 => {
                if let Some((number, 0, CLASS_COMM)) = current
                    && Some(number) == comm
                    && d[2] & 0x80 != 0
                    && d[3] & 3 == 3
                {
                    notify.get_or_insert(Interrupt {
                        address: d[2],
                        mps: u16::from_le_bytes([d[4], d[5]]) & 0x7ff,
                        interval: d[6],
                    });
                }
            }
            _ => {}
        }
    }
    let (data_alt, bulk_in, bulk_out) = found?;
    Some(Function {
        model: Model::Acm,
        configuration: configuration?,
        control: comm?,
        data: data?,
        data_alt,
        bulk_in,
        bulk_out,
        notify,
        capabilities,
    })
}

/// FTDI's vendor ID and the single-port chips gala drives: the FT232AM,
/// BM and R (6001) and the FT-X series (6015), whose baud rates are
/// AN232B-05's.
const FTDI_VENDOR: u16 = 0x0403;
const FTDI_PRODUCTS: [u16; 2] = [0x6001, 0x6015];

/// Finds an FTDI FT232's interface (the device's IDs, then a vendor
/// interface with a bulk IN and a bulk OUT endpoint).
pub fn find_ftdi(vendor: u16, product: u16, desc: &[u8]) -> Option<Function> {
    if vendor != FTDI_VENDOR || !FTDI_PRODUCTS.contains(&product) {
        return None;
    }
    let mut configuration = None;
    for (at, d) in walk(desc) {
        match d[1] {
            DESC_CONFIGURATION if d.len() >= 9 => configuration = Some(d[5]),
            DESC_INTERFACE if d.len() >= 9 && d[5] == CLASS_VENDOR => {
                if let (Some(bulk_in), Some(bulk_out)) = bulk_pair(desc, at + d.len()) {
                    return Some(Function {
                        model: Model::Ftdi,
                        configuration: configuration?,
                        control: d[2],
                        data: d[2],
                        data_alt: d[3],
                        bulk_in,
                        bulk_out,
                        notify: None,
                        capabilities: 0,
                    });
                }
            }
            _ => {}
        }
    }
    None
}

/// A line's settings: the rate, and the data bits (5 to 8), parity (0
/// none, 1 odd, 2 even, 3 mark, 4 space) and stop bits (0 one, 1 one and
/// a half, 2 two) as Windows' SERIAL_LINE_CONTROL numbers them; a break
/// being sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    pub baud: u32,
    pub bits: u8,
    pub parity: u8,
    pub stop: u8,
    pub brk: bool,
}

/// Why a request to an adapter was not done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The adapter is gone (unplugged, or a transfer of its failed).
    Gone,
    /// The adapter cannot do it (a rate or setting it does not have).
    Unsupported,
    /// The adapter refused the request (a stall), or it failed.
    Refused,
}

/// A serial adapter in use, as `usb::serial_ports` lists them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    /// Which device it is (`xhci`'s id: one plugged in again is another).
    pub id: u32,
    pub port: u8,
    pub model: Model,
    pub vendor: u16,
    pub product: u16,
}

/// What a receive took: the bytes, the modem lines (MSR's high nibble)
/// now, the line errors (LSR bits) since the last receive, and whether
/// a ring signal came.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Received {
    pub len: usize,
    pub lines: u8,
    pub errors: u8,
    pub ring: bool,
}

/// Whether an adapter of `model` can carry `line`: ACM any rate but 0
/// and 5 to 8 data bits; an FTDI a rate whose divisor comes within 3%
/// and 7 or 8 data bits (`ftdi_divisor`, `ftdi_data`). Parity and stop
/// bits as Windows numbers them, every one.
pub fn check(model: Model, line: &Line) -> Result<(), Failure> {
    if line.parity > 4 || line.stop > 2 {
        return Err(Failure::Unsupported);
    }
    let ok = match model {
        Model::Acm => line.baud != 0 && (5..=8).contains(&line.bits),
        Model::Ftdi => ftdi_divisor(line.baud).is_some() && ftdi_data(line).is_some(),
    };
    if ok { Ok(()) } else { Err(Failure::Unsupported) }
}

// CDC-ACM (PSTN 1.2, 6.3).

/// bmRequestType of a class request to the interface, host to device.
pub const ACM_REQUEST_TYPE: u8 = 0x21;
pub const SET_LINE_CODING: u8 = 0x20;
pub const SET_CONTROL_LINE_STATE: u8 = 0x22;
pub const SEND_BREAK: u8 = 0x23;
/// SERIAL_STATE's bNotification (PSTN 1.2, 6.5.4).
pub const SERIAL_STATE: u8 = 0x20;

/// SET_LINE_CODING's data (PSTN 1.2, table 17): dwDTERate, bCharFormat,
/// bParityType, bDataBits.
pub fn line_coding(line: &Line) -> [u8; 7] {
    let r = line.baud.to_le_bytes();
    [r[0], r[1], r[2], r[3], line.stop, line.parity, line.bits]
}

/// SET_CONTROL_LINE_STATE's wValue (table 18): D0 DTR, D1 RTS (the
/// carrier's activation).
pub fn control_line_state(dtr: bool, rts: bool) -> u16 {
    u16::from(dtr) | u16::from(rts) << 1
}

/// SERIAL_STATE's UART state bitmap (PSTN 1.2, table 31) as a 16550
/// would say it: the lines (bRxCarrier is DCD, bTxCarrier DSR; ACM has no
/// CTS), the errors (bOverRun, bParity, bFraming, bBreak, each an event
/// that the next SERIAL_STATE clears) and bRingSignal.
pub fn serial_state(bits: u16) -> (u8, u8, bool) {
    let mut lines = 0;
    if bits & 0x01 != 0 {
        lines |= DCD;
    }
    if bits & 0x02 != 0 {
        lines |= DSR;
    }
    let mut errors = 0;
    for (bit, error) in [(0x04, BREAK), (0x10, FRAMING), (0x20, PARITY), (0x40, OVERRUN)] {
        if bits & bit != 0 {
            errors |= error;
        }
    }
    (lines, errors, bits & 0x08 != 0)
}

// FTDI (AN232B-05 for the baud rates, AN232B-04 for the status bytes).

/// bmRequestType of a vendor request to the device, host to device.
pub const FTDI_REQUEST_TYPE: u8 = 0x40;
/// The vendor requests: reset (wValue 0 the chip, 1 purge what it
/// received, 2 purge what it is to send), DTR and RTS, flow control,
/// baud rate divisor, data characteristics, latency timer.
pub const FTDI_RESET: u8 = 0;
pub const FTDI_MODEM_CTRL: u8 = 1;
pub const FTDI_SET_FLOW_CTRL: u8 = 2;
pub const FTDI_SET_BAUD_RATE: u8 = 3;
pub const FTDI_SET_DATA: u8 = 4;
pub const FTDI_SET_LATENCY_TIMER: u8 = 9;
pub const FTDI_PURGE_RX: u16 = 1;
pub const FTDI_PURGE_TX: u16 = 2;
/// The latency timer gala sets: the chip sends what it holds after this
/// many milliseconds without a full packet (its default, 16).
pub const FTDI_LATENCY_MS: u16 = 16;

/// The FT232's baud clock: 48 MHz over 16.
const FTDI_CLOCK: u64 = 3_000_000;
/// The encoding of each eighth of the divisor's fraction (AN232B-05:
/// 0, 0.125, 0.25, ... 0.875 as the chip numbers them).
const FTDI_EIGHTHS: [u16; 8] = [0, 3, 2, 4, 1, 5, 6, 7];

/// The baud rate divisor for `baud` (AN232B-05): 3 MHz divided by an
/// integer of 2 to 16383 and a fraction in eighths, or 0 for 3 MBaud and
/// 1 for 2 MBaud; the rate it gives must be within 3% of the one asked
/// for. SET_BAUD_RATE's wValue (the integer, the fraction's two low
/// bits in 14-15) and wIndex (its high bit), and the rate it gives.
pub fn ftdi_divisor(baud: u32) -> Option<(u16, u16, u32)> {
    if baud == 0 {
        return None;
    }
    let within = |actual: u64| actual.abs_diff(u64::from(baud)) * 100 <= 3 * u64::from(baud);
    for (rate, value) in [(3_000_000u64, 0u16), (2_000_000, 1)] {
        if within(rate) {
            return Some((value, 0, rate as u32));
        }
    }
    // The divisor in eighths, rounded to the nearest.
    let eighths = (FTDI_CLOCK * 8 * 2 / u64::from(baud)).div_ceil(2);
    let n = eighths / 8;
    if !(2..=0x3fff).contains(&n) {
        return None;
    }
    let actual = FTDI_CLOCK * 8 / eighths;
    if !within(actual) {
        return None;
    }
    let code = FTDI_EIGHTHS[(eighths % 8) as usize];
    Some((n as u16 | (code & 3) << 14, code >> 2, actual as u32))
}

/// SET_DATA's wValue: data bits in 0-7, parity in 8-10, stop bits in
/// 11-13 (both as `Line` numbers them), a break in 14. None for data
/// bits other than 7 or 8 and for one and a half stop bits (the FT232's
/// UART has 1 or 2).
pub fn ftdi_data(line: &Line) -> Option<u16> {
    if !(7..=8).contains(&line.bits) || line.parity > 4 || !matches!(line.stop, 0 | 2) {
        return None;
    }
    Some(
        u16::from(line.bits)
            | u16::from(line.parity) << 8
            | u16::from(line.stop) << 11
            | u16::from(line.brk) << 14,
    )
}

/// MODEM_CTRL's wValue: DTR in bit 0 and RTS in bit 1, each with its
/// bit in the high byte saying it is to be set (both are).
pub fn ftdi_modem(dtr: bool, rts: bool) -> u16 {
    0x0300 | u16::from(dtr) | u16::from(rts) << 1
}

/// What an FTDI packet's two status bytes say (AN232B-04): the modem
/// lines (the first byte's high nibble: CTS, DSR, RI, DCD, as a 16550's
/// MSR) and the line status (the second: data ready, overrun, parity,
/// framing, break, transmitter holding register and transmitter empty,
/// as a 16550's LSR).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub lines: u8,
    pub errors: u8,
    pub tx_empty: bool,
}

/// Takes the two status bytes off every packet of a transfer in
/// (`transfer`, as long as it was; a packet is `mps` bytes, the last
/// one may be shorter), moving the data to the front of `transfer`: the
/// data's length and the status (the lines of the last packet, the
/// errors of all). A piece shorter than the two bytes is no packet and
/// is dropped.
pub fn ftdi_strip(transfer: &mut [u8], mps: usize) -> (usize, Option<Status>) {
    if mps <= 2 {
        return (0, None);
    }
    let (mut len, mut status) = (0, None::<Status>);
    let mut at = 0;
    while at < transfer.len() {
        let end = (at + mps).min(transfer.len());
        if end - at >= 2 {
            let (modem, line) = (transfer[at], transfer[at + 1]);
            let s = status.get_or_insert_default();
            s.lines = modem & 0xf0;
            s.errors |= line & (OVERRUN | PARITY | FRAMING | BREAK);
            s.tx_empty = line & 0x40 != 0;
            transfer.copy_within(at + 2..end, len);
            len += end - at - 2;
        }
        at = end;
    }
    (len, status)
}

#[cfg(test)]
mod tests;
