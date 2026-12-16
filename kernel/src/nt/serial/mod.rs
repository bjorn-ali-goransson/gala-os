//! Serial ports: `\Device\Serial<n>` with its DOS name `\??\COM<n+1>`,
//! what kernel32's comm functions and ReadFile and WriteFile reach through
//! `\\.\COM2` (ROADMAP SER step 1; ARCHITECTURE "Serial ports").
//!
//! **The requests are Windows'.** A program's open, reads, writes and the
//! IOCTL_SERIAL_* requests of ntddser.h, with its structures (they hold no
//! pointers, so 32- and 64-bit callers share them), are answered here as
//! Microsoft documents them: the line's settings (baud rate, line
//! control, handshake and flow, special characters), the timeouts
//! (`timeouts`), the queue, purges, the error and status report
//! (ClearCommError's), the modem lines, and the event mask and its wait
//! (WaitCommEvent's). A port is opened by one handle at a time
//! (STATUS_ACCESS_DENIED for a second), and its settings stay from one
//! open to the next.
//!
//! **The device is a 16550** (`uart`): a PC's legacy UART at the I/O
//! ports the platform names (x86-64's COM2 at 0x2f8; COM1 is the
//! kernel's log), reached through `nt::platform`'s `SerialPorts`. It is
//! **polled**: no interrupt is routed (the kernel has no I/O APIC driver
//! yet), so while a port is open the `serial` kernel thread reads its
//! status every millisecond, moving what came into the port's input
//! queue (`ring`), noting line errors and modem line changes, and waking
//! whoever waits; with no port open it sleeps on `KICK`. Writes are put
//! into the transmit FIFO by the writing thread itself, a FIFO's worth
//! (16 bytes) at a time as it empties. The stopgap is named in ROADMAP's
//! "Known issues and stopgaps": a 1 ms poll keeps up with a 16-byte FIFO
//! at 115200 baud only just, so a real UART at that rate can overrun
//! when the poll is late (counted and reported as CE_OVERRUN).
//!
//! **Every request completes in its call**: a read waits there under its
//! timeouts, a write until its bytes are in the FIFO, WaitCommEvent until
//! an event in the mask comes. An overlapped handle's requests complete
//! the same way (with its event, its completion routine), which is
//! correct (a request may complete at once) but blocks the thread that
//! asked; requests that pend are the next step (ROADMAP SER).
//!
//! **Observability**: each open, refusal and close (with the bytes each
//! way and the errors) and the settings in effect are logged (`serial:`
//! lines) and are `events=serial` events with line errors (overrun,
//! parity, framing, break, a full queue) and modem line changes; the
//! state dump has every port (`Summary`); what is not done (XON/XOFF
//! flow control, RTS toggling, IOCTLs gala lacks) is in the ledger.

/// The kernel log (host unit tests have no console: the arguments are
/// only evaluated).
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        #[cfg(not(test))]
        $level!($($arg)*);
        #[cfg(test)]
        let _ = format_args!($($arg)*);
    };
}

pub mod ring;
pub mod timeouts;
pub mod uart;

use alloc::vec::Vec;
use core::fmt;

use super::object::{Event, EventType, KObject, ObjectBody, ObjectRef};
use super::platform;
use super::status::NtStatus;
use super::wait::{self, Dispatcher, Timeout, WaitReason};
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;
use ring::Ring;
use timeouts::{Step, Timeouts};
use uart::LineControl;

const fn ctl_code(function: u32) -> u32 {
    // FILE_DEVICE_SERIAL_PORT, METHOD_BUFFERED, FILE_ANY_ACCESS.
    (0x1b << 16) | (function << 2)
}

pub const IOCTL_SERIAL_SET_BAUD_RATE: u32 = ctl_code(1);
pub const IOCTL_SERIAL_SET_QUEUE_SIZE: u32 = ctl_code(2);
pub const IOCTL_SERIAL_SET_LINE_CONTROL: u32 = ctl_code(3);
pub const IOCTL_SERIAL_SET_BREAK_ON: u32 = ctl_code(4);
pub const IOCTL_SERIAL_SET_BREAK_OFF: u32 = ctl_code(5);
pub const IOCTL_SERIAL_IMMEDIATE_CHAR: u32 = ctl_code(6);
pub const IOCTL_SERIAL_SET_TIMEOUTS: u32 = ctl_code(7);
pub const IOCTL_SERIAL_GET_TIMEOUTS: u32 = ctl_code(8);
pub const IOCTL_SERIAL_SET_DTR: u32 = ctl_code(9);
pub const IOCTL_SERIAL_CLR_DTR: u32 = ctl_code(10);
pub const IOCTL_SERIAL_RESET_DEVICE: u32 = ctl_code(11);
pub const IOCTL_SERIAL_SET_RTS: u32 = ctl_code(12);
pub const IOCTL_SERIAL_CLR_RTS: u32 = ctl_code(13);
pub const IOCTL_SERIAL_SET_XOFF: u32 = ctl_code(14);
pub const IOCTL_SERIAL_SET_XON: u32 = ctl_code(15);
pub const IOCTL_SERIAL_GET_WAIT_MASK: u32 = ctl_code(16);
pub const IOCTL_SERIAL_SET_WAIT_MASK: u32 = ctl_code(17);
pub const IOCTL_SERIAL_WAIT_ON_MASK: u32 = ctl_code(18);
pub const IOCTL_SERIAL_PURGE: u32 = ctl_code(19);
pub const IOCTL_SERIAL_GET_BAUD_RATE: u32 = ctl_code(20);
pub const IOCTL_SERIAL_GET_LINE_CONTROL: u32 = ctl_code(21);
pub const IOCTL_SERIAL_GET_CHARS: u32 = ctl_code(22);
pub const IOCTL_SERIAL_SET_CHARS: u32 = ctl_code(23);
pub const IOCTL_SERIAL_GET_HANDFLOW: u32 = ctl_code(24);
pub const IOCTL_SERIAL_SET_HANDFLOW: u32 = ctl_code(25);
pub const IOCTL_SERIAL_GET_MODEMSTATUS: u32 = ctl_code(26);
pub const IOCTL_SERIAL_GET_COMMSTATUS: u32 = ctl_code(27);
pub const IOCTL_SERIAL_GET_PROPERTIES: u32 = ctl_code(29);
pub const IOCTL_SERIAL_GET_DTRRTS: u32 = ctl_code(30);
pub const IOCTL_SERIAL_CONFIG_SIZE: u32 = ctl_code(32);
pub const IOCTL_SERIAL_GET_STATS: u32 = ctl_code(35);
pub const IOCTL_SERIAL_CLEAR_STATS: u32 = ctl_code(36);
pub const IOCTL_SERIAL_GET_MODEM_CONTROL: u32 = ctl_code(37);
pub const IOCTL_SERIAL_SET_MODEM_CONTROL: u32 = ctl_code(38);
pub const IOCTL_SERIAL_SET_FIFO_CONTROL: u32 = ctl_code(39);

/// FILE_FS_DEVICE_INFORMATION's DeviceType (GetFileType: FILE_TYPE_CHAR).
pub const FILE_DEVICE_SERIAL_PORT: u32 = 0x1b;

/// SERIAL_ERROR_* (ClearCommError's CE_BREAK, CE_FRAME, CE_OVERRUN,
/// CE_RXOVER, CE_RXPARITY).
const ERROR_BREAK: u32 = 0x01;
const ERROR_FRAMING: u32 = 0x02;
const ERROR_OVERRUN: u32 = 0x04;
const ERROR_QUEUEOVERRUN: u32 = 0x08;
const ERROR_PARITY: u32 = 0x10;

/// SERIAL_EV_*: the events SetCommMask may ask for.
const EV_RXCHAR: u32 = 0x0001;
const EV_RXFLAG: u32 = 0x0002;
const EV_TXEMPTY: u32 = 0x0004;
const EV_CTS: u32 = 0x0008;
const EV_DSR: u32 = 0x0010;
const EV_RLSD: u32 = 0x0020;
const EV_BREAK: u32 = 0x0040;
const EV_ERR: u32 = 0x0080;
const EV_RING: u32 = 0x0100;
const EV_RX80FULL: u32 = 0x0400;
/// Every event a mask may hold (EV_PERR, EV_EVENT1 and EV_EVENT2 are
/// taken and never happen).
const EV_ALL: u32 = 0x1fff;

/// SERIAL_HANDFLOW's ControlHandShake.
const DTR_MASK: u32 = 0x03;
const DTR_CONTROL: u32 = 0x01;
const DTR_HANDSHAKE: u32 = 0x02;
const CTS_HANDSHAKE: u32 = 0x08;
const DSR_HANDSHAKE: u32 = 0x10;
const DCD_HANDSHAKE: u32 = 0x20;
const DSR_SENSITIVITY: u32 = 0x40;
const ERROR_ABORT: u32 = 0x8000_0000;
const CONTROL_INVALID: u32 = 0x7fff_ff84;
/// SERIAL_HANDFLOW's FlowReplace.
const AUTO_TRANSMIT: u32 = 0x01;
const AUTO_RECEIVE: u32 = 0x02;
const ERROR_CHAR: u32 = 0x04;
const NULL_STRIPPING: u32 = 0x08;
const BREAK_CHAR: u32 = 0x10;
const RTS_MASK: u32 = 0xc0;
const RTS_CONTROL: u32 = 0x40;
const RTS_HANDSHAKE: u32 = 0x80;
const TRANSMIT_TOGGLE: u32 = 0xc0;
const FLOW_INVALID: u32 = 0x7fff_ff20;

/// SERIAL_TX_WAITING_FOR_* (COMSTAT's fCtsHold, fDsrHold, fRlsdHold).
const HOLD_CTS: u32 = 0x01;
const HOLD_DSR: u32 = 0x02;
const HOLD_DCD: u32 = 0x04;

/// SERIAL_PURGE_*.
const PURGE_TXABORT: u32 = 1;
const PURGE_RXABORT: u32 = 2;
const PURGE_TXCLEAR: u32 = 4;
const PURGE_RXCLEAR: u32 = 8;

/// The input queue a port starts with, and the most SET_QUEUE_SIZE gives.
const QUEUE_DEFAULT: usize = 4096;
const QUEUE_MAX: usize = 1 << 20;
/// Bytes taken from a UART in one poll, at most (a UART that keeps
/// saying it has data, as an absent one reading 0xff would, cannot hold
/// the poll).
const POLL_BYTES: usize = 256;
/// Threads blocked in one port's requests at once, at most.
const WAITERS: usize = 8;
/// The baud rate a port starts with (until a program sets one).
const BAUD_DEFAULT: u32 = 9600;

/// SERIAL_HANDFLOW.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct HandFlow {
    control: u32,
    replace: u32,
    xon_limit: i32,
    xoff_limit: i32,
}

/// SERIAL_CHARS: EofChar, ErrorChar, BreakChar, EventChar, XonChar,
/// XoffChar.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Chars([u8; 6]);

impl Chars {
    fn error(&self) -> u8 {
        self.0[1]
    }
    fn brk(&self) -> u8 {
        self.0[2]
    }
    fn event(&self) -> u8 {
        self.0[3]
    }
}

/// SERIALPERF_STATS, and the breaks seen.
#[derive(Clone, Copy, Default)]
struct Stats {
    received: u32,
    sent: u32,
    framing: u32,
    overrun: u32,
    queue_overrun: u32,
    parity: u32,
    breaks: u32,
}

/// The settings a program sets, as logged last (`Port::logged`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Settings {
    baud: u32,
    line: LineControl,
    flow: HandFlow,
}

struct Port {
    /// The platform's index of its UART.
    hw: usize,
    /// `\Device\Serial<unit>`.
    unit: u32,
    /// `COM2`.
    name: &'static str,
    base: u16,
    irq: u8,
    /// The process that has it open (one open at a time).
    owner: Option<u64>,
    baud: u32,
    line: LineControl,
    flow: HandFlow,
    chars: Chars,
    timeouts: Timeouts,
    rx: Ring,
    /// The modem control register as last written (DTR, RTS, ...).
    mcr: u8,
    brk: bool,
    /// The modem status lines as last read (MSR's high bits).
    msr: u8,
    /// SERIAL_ERROR_* since the last GET_COMMSTATUS.
    errors: u32,
    /// The kinds of error logged during this open (one line each).
    logged_errors: u32,
    mask: u32,
    /// The events in `mask` that happened since the last wait took them.
    history: u32,
    /// Bumped by PURGE_RXABORT, PURGE_TXABORT and SET_WAIT_MASK: requests
    /// started before are ended (STATUS_CANCELLED; a wait with 0).
    rx_gen: u32,
    tx_gen: u32,
    wait_gen: u32,
    /// A WAIT_ON_MASK is waiting (one at a time).
    event_waiting: bool,
    /// Bytes went into the FIFO since it was last seen idle (EV_TXEMPTY).
    tx_busy: bool,
    stats: Stats,
    /// The settings last logged: a change is logged at the next request
    /// that uses the line, or at the close.
    logged: Option<Settings>,
    /// The events of the threads blocked in this port's requests, each
    /// signaled at every change they may be waiting for.
    waiters: [Option<ObjectRef>; WAITERS],
    reads: u32,
    writes: u32,
}

static PORTS: IrqMutex<Vec<Port>> = IrqMutex::named("serial.ports", Vec::new());

/// The poll thread's: signaled when a port is opened (it sleeps on it
/// while none is).
static KICK: IrqMutex<Option<ObjectRef>> = IrqMutex::named("serial.kick", None);

fn event(what: &str, port: &str, pid: u64, rest: fmt::Arguments) {
    crate::events::emit(
        crate::events::Category::Serial,
        "serial",
        format_args!(r#""what":"{what}","port":"{port}","pid":{pid}{rest}"#),
    );
}

fn wide(s: fmt::Arguments) -> Result<Vec<u16>, NtStatus> {
    let name = super::disk::name(s);
    let mut out = Vec::new();
    for c in name.as_str().encode_utf16() {
        out.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(out)
}

fn new_event() -> Result<ObjectRef, NtStatus> {
    let e = Event { kind: EventType::Notification, dispatcher: Dispatcher::new(0) };
    KObject::new(ObjectBody::Event(e)).map_err(|_| NtStatus::NO_MEMORY)
}

impl Port {
    fn rd(&self, reg: u8) -> u8 {
        platform::uart_read(self.hw, reg)
    }

    fn wr(&self, reg: u8, value: u8) {
        platform::uart_write(self.hw, reg, value)
    }

    fn settings(&self) -> Settings {
        Settings { baud: self.baud, line: self.line, flow: self.flow }
    }

    /// Programs the divisor and the line control register.
    fn program_line(&self) -> Result<(), NtStatus> {
        let divisor = uart::divisor(self.baud)?;
        let lcr = self.line.lcr()? | if self.brk { uart::LCR_BREAK } else { 0 };
        self.wr(uart::LCR, uart::LCR_DLAB);
        self.wr(uart::DATA, divisor as u8);
        self.wr(uart::IER, (divisor >> 8) as u8);
        self.wr(uart::LCR, lcr);
        Ok(())
    }

    fn set_mcr(&mut self, mcr: u8) {
        self.mcr = mcr;
        self.wr(uart::MCR, mcr);
    }

    fn set_line_bit(&mut self, bit: u8, on: bool) {
        let mcr = if on { self.mcr | bit } else { self.mcr & !bit };
        if mcr != self.mcr {
            self.set_mcr(mcr);
        }
    }

    /// DTR and RTS as the handshake settings say (a handshake line starts
    /// on: there is room).
    fn apply_flow_lines(&mut self) {
        let dtr = self.flow.control & DTR_MASK != 0;
        let rts = matches!(self.flow.replace & RTS_MASK, RTS_CONTROL | RTS_HANDSHAKE);
        self.set_line_bit(uart::MCR_DTR, dtr);
        self.set_line_bit(uart::MCR_RTS, rts);
    }

    /// Why the transmitter waits (SERIAL_TX_WAITING_FOR_*): an output
    /// handshake whose line is off.
    fn hold(&self) -> u32 {
        let mut hold = 0;
        for (flag, line, why) in [
            (CTS_HANDSHAKE, uart::MSR_CTS, HOLD_CTS),
            (DSR_HANDSHAKE, uart::MSR_DSR, HOLD_DSR),
            (DCD_HANDSHAKE, uart::MSR_DCD, HOLD_DCD),
        ] {
            if self.flow.control & flag != 0 && self.msr & line == 0 {
                hold |= why;
            }
        }
        hold
    }

    fn wake_all(&self) {
        for w in self.waiters.iter().flatten() {
            wait::set_signal(w, 1);
        }
    }

    /// Reads the modem status: the events its changes make, and whether
    /// anything changed.
    fn read_lines(&mut self) -> (u32, bool) {
        let msr = self.rd(uart::MSR);
        let lines = msr & uart::MSR_LINES;
        let changed = lines ^ self.msr;
        self.msr = lines;
        let mut events = 0;
        for (line, ev) in
            [(uart::MSR_CTS, EV_CTS), (uart::MSR_DSR, EV_DSR), (uart::MSR_DCD, EV_RLSD)]
        {
            if changed & line != 0 {
                events |= ev;
            }
        }
        if msr & uart::MSR_RI_ENDED != 0 {
            events |= EV_RING;
        }
        (events, changed != 0 || events != 0)
    }

    /// One poll: what came, the line errors and the modem lines. Returns
    /// what to report once the lock is let go.
    fn poll(&mut self) -> Polled {
        let mut p = Polled::default();
        let mut events = 0;
        for _ in 0..POLL_BYTES {
            let lsr = self.rd(uart::LSR);
            let errors = lsr & uart::LSR_ERRORS;
            if errors != 0 {
                p.lsr |= errors;
                self.note_lsr(errors);
                events |= if errors & uart::LSR_BREAK != 0 { EV_BREAK } else { 0 };
                events |= if errors & !uart::LSR_BREAK != 0 { EV_ERR } else { 0 };
            }
            if lsr & uart::LSR_DATA == 0 {
                if self.tx_busy && lsr & uart::LSR_IDLE != 0 {
                    self.tx_busy = false;
                    events |= EV_TXEMPTY;
                }
                break;
            }
            let mut byte = self.rd(uart::DATA);
            if errors & uart::LSR_BREAK != 0 {
                // A break reads as a NUL; it is queued only as BreakChar.
                if self.flow.replace & BREAK_CHAR == 0 {
                    continue;
                }
                byte = self.chars.brk();
            } else if errors & (uart::LSR_PARITY | uart::LSR_FRAMING) != 0
                && self.flow.replace & ERROR_CHAR != 0
            {
                byte = self.chars.error();
            }
            if byte == 0 && self.flow.replace & NULL_STRIPPING != 0 {
                continue;
            }
            if self.flow.control & DSR_SENSITIVITY != 0 && self.msr & uart::MSR_DSR == 0 {
                continue;
            }
            if !self.rx.push(byte) {
                self.errors |= ERROR_QUEUEOVERRUN;
                self.stats.queue_overrun += 1;
                p.queue_full += 1;
                continue;
            }
            p.received += 1;
            self.stats.received = self.stats.received.wrapping_add(1);
            events |= EV_RXCHAR;
            if byte == self.chars.event() {
                events |= EV_RXFLAG;
            }
        }
        if p.received > 0 && self.rx.len() * 5 >= self.rx.capacity() * 4 {
            events |= EV_RX80FULL;
        }
        let (line_events, lines_changed) = self.read_lines();
        events |= line_events;
        p.lines_changed = lines_changed;
        // Receive handshake: the line drops when fewer than XoffLimit
        // bytes of room are left, and comes back once no more than
        // XonLimit are queued.
        let free = self.rx.free() as i64;
        let queued = self.rx.len() as i64;
        let receive_lines = [
            (self.flow.control & DTR_MASK == DTR_HANDSHAKE, uart::MCR_DTR),
            (self.flow.replace & RTS_MASK == RTS_HANDSHAKE, uart::MCR_RTS),
        ];
        for (handshake, bit) in receive_lines {
            if !handshake {
                continue;
            }
            if free < i64::from(self.flow.xoff_limit) {
                self.set_line_bit(bit, false);
            } else if queued <= i64::from(self.flow.xon_limit) {
                self.set_line_bit(bit, true);
            }
        }
        let new = events & self.mask & !self.history;
        self.history |= events & self.mask;
        if p.received > 0 || new != 0 || p.lsr != 0 || lines_changed || p.queue_full > 0 {
            self.wake_all();
        }
        p
    }

    /// Counts a line status's errors (SERIAL_ERROR_*, the statistics).
    fn note_lsr(&mut self, errors: u8) {
        for (bit, error) in [
            (uart::LSR_OVERRUN, ERROR_OVERRUN),
            (uart::LSR_PARITY, ERROR_PARITY),
            (uart::LSR_FRAMING, ERROR_FRAMING),
            (uart::LSR_BREAK, ERROR_BREAK),
        ] {
            if errors & bit != 0 {
                self.errors |= error;
                let count = match error {
                    ERROR_OVERRUN => &mut self.stats.overrun,
                    ERROR_PARITY => &mut self.stats.parity,
                    ERROR_FRAMING => &mut self.stats.framing,
                    _ => &mut self.stats.breaks,
                };
                *count = count.wrapping_add(1);
            }
        }
    }

    /// Registers `event` as a waiter's (STATUS_INSUFFICIENT_RESOURCES
    /// when WAITERS already wait).
    fn add_waiter(&mut self, event: &ObjectRef) -> Result<usize, NtStatus> {
        let slot = self
            .waiters
            .iter()
            .position(Option::is_none)
            .ok_or(NtStatus::INSUFFICIENT_RESOURCES)?;
        self.waiters[slot] = Some(event.clone());
        Ok(slot)
    }

    /// The settings to log, if they changed since the last line.
    fn take_settings_note(&mut self) -> Option<Settings> {
        let now = self.settings();
        if self.logged == Some(now) {
            return None;
        }
        self.logged = Some(now);
        Some(now)
    }
}

/// What a poll saw, reported after the lock is let go.
#[derive(Default)]
struct Polled {
    received: u32,
    queue_full: u32,
    /// LSR error bits seen.
    lsr: u8,
    lines_changed: bool,
}

/// "115200 baud 8N1, DTR on, RTS on, flow none".
struct Describe(Settings, u8);

impl fmt::Display for Describe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Describe(s, mcr) = self;
        let on = |b: bool| if b { "on" } else { "off" };
        write!(
            f,
            "{} baud {}, DTR {}, RTS {}, flow",
            s.baud,
            s.line,
            on(mcr & uart::MCR_DTR != 0),
            on(mcr & uart::MCR_RTS != 0)
        )?;
        let mut any = false;
        for (set, name) in [
            (s.flow.control & CTS_HANDSHAKE != 0, " CTS"),
            (s.flow.control & DSR_HANDSHAKE != 0, " DSR"),
            (s.flow.control & DCD_HANDSHAKE != 0, " DCD"),
            (s.flow.control & DTR_MASK == DTR_HANDSHAKE, " DTR-handshake"),
            (s.flow.replace & RTS_MASK == RTS_HANDSHAKE, " RTS-handshake"),
            (s.flow.replace & RTS_MASK == TRANSMIT_TOGGLE, " RTS-toggle (not done)"),
            (s.flow.replace & (AUTO_TRANSMIT | AUTO_RECEIVE) != 0, " XON/XOFF (not done)"),
        ] {
            if set {
                f.write_str(name)?;
                any = true;
            }
        }
        if !any {
            f.write_str(" none")?;
        }
        Ok(())
    }
}

/// The DOS name's number (`COM2`: 2).
fn com_number(name: &str) -> Option<u32> {
    name.strip_prefix("COM")?.parse().ok()
}

/// Finds the machine's serial ports and names each (`\Device\Serial<n>`,
/// `\??\COM<n+1>`, a SERIALCOMM value); starts the poll thread if there
/// is one. Called after the registry is up.
pub fn init() {
    let mut found = 0;
    for hw in 0..platform::uart_count() {
        let Some((base, name, irq)) = platform::uart_describe(hw) else { continue };
        if !platform::uart_probe(hw) {
            log!(info, "serial: no UART at I/O {base:#x} ({name})");
            continue;
        }
        match publish(hw, base, name, irq) {
            Ok(()) => found += 1,
            Err(e) => {
                log!(
                    warn,
                    "serial: {name} at I/O {base:#x} not named ({e:?}): no program can open it"
                );
            }
        }
    }
    if found == 0 {
        return;
    }
    let kick = match new_event() {
        Ok(e) => e,
        Err(e) => {
            log!(warn, "serial: no poll thread ({e:?}): the ports open but nothing is received");
            return;
        }
    };
    *KICK.lock() = Some(kick);
    if let Err(e) = platform::spawn("serial", poll_thread, 0) {
        log!(warn, "serial: no poll thread ({e:?}): the ports open but nothing is received");
    }
}

/// Names port `hw` and puts its UART in a known state: 9600 8N1, FIFOs
/// on, interrupts off, DTR and RTS off until it is opened.
fn publish(hw: usize, base: u16, name: &'static str, irq: u8) -> Result<(), NtStatus> {
    let unit =
        com_number(name).and_then(|n| n.checked_sub(1)).ok_or(NtStatus::INVALID_PARAMETER)?;
    let port = Port {
        hw,
        unit,
        name,
        base,
        irq,
        owner: None,
        baud: BAUD_DEFAULT,
        line: LineControl::DEFAULT,
        flow: HandFlow {
            control: DTR_CONTROL,
            replace: RTS_CONTROL,
            xon_limit: (QUEUE_DEFAULT / 2) as i32,
            xoff_limit: (QUEUE_DEFAULT / 8) as i32,
        },
        chars: Chars([0, 0, 0, 0, 0x11, 0x13]),
        timeouts: Timeouts::default(),
        rx: Ring::new(QUEUE_DEFAULT)?,
        mcr: 0,
        brk: false,
        msr: 0,
        errors: 0,
        logged_errors: 0,
        mask: 0,
        history: 0,
        rx_gen: 0,
        tx_gen: 0,
        wait_gen: 0,
        event_waiting: false,
        tx_busy: false,
        stats: Stats::default(),
        logged: None,
        waiters: [const { None }; WAITERS],
        reads: 0,
        writes: 0,
    };
    port.wr(uart::IER, 0);
    port.program_line()?;
    port.wr(uart::FCR, uart::FCR_ON);
    port.wr(uart::MCR, 0);
    let index = {
        let mut ports = PORTS.lock();
        ports.try_reserve(1).map_err(|_| NtStatus::NO_MEMORY)?;
        let index = ports.len();
        ports.try_push(port).map_err(|_| NtStatus::NO_MEMORY)?;
        index
    };
    let device = KObject::with_permanence(ObjectBody::SerialDevice(index as u8), true)
        .map_err(|_| NtStatus::NO_MEMORY)?;
    let device_name = wide(format_args!("\\Device\\Serial{unit}"))?;
    super::namespace::create(None, &device_name, device, false, false)?;
    let link = super::namespace::new_symbolic_link(&device_name)?;
    super::namespace::create(None, &wide(format_args!("\\??\\{name}"))?, link, false, false)?;
    list_in_serialcomm(&device_name, name)?;
    log!(
        info,
        "serial: \\Device\\Serial{unit} ({name}): a 16550 at I/O {base:#x}, IRQ {irq} not routed (polled every millisecond while open)"
    );
    Ok(())
}

/// `HKLM\HARDWARE\DEVICEMAP\SERIALCOMM`: the value `\Device\Serial<n>`,
/// REG_SZ `COM<n+1>` (volatile keys, as HARDWARE is on Windows: made
/// again at every boot from the ports found).
fn list_in_serialcomm(device: &[u16], name: &str) -> Result<(), NtStatus> {
    use super::registry::{self, REG_OPTION_VOLATILE, ROOT};
    let hardware = wide(format_args!("\\Registry\\Machine\\HARDWARE"))?;
    let (devicemap, serialcomm) =
        (wide(format_args!("DEVICEMAP"))?, wide(format_args!("SERIALCOMM"))?);
    let mut data = wide(format_args!("{name}"))?;
    data.try_push(0).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(2 * data.len()).map_err(|_| NtStatus::NO_MEMORY)?;
    for unit in &data {
        let _ = bytes.try_extend_from_slice(&unit.to_le_bytes());
    }
    let now = platform::system_time();
    registry::with(|r| {
        let at = r.lookup(ROOT, registry::Registry::absolute(&hardware)?)?;
        let (at, _) = r.create(at, &devicemap, REG_OPTION_VOLATILE, &[], now)?;
        let (at, _) = r.create(at, &serialcomm, REG_OPTION_VOLATILE, &[], now)?;
        r.set_value(at, device, 1, &bytes, now)
    })
}

/// One open of a port: the program's handle to it.
pub struct File {
    port: usize,
    pub dispatcher: Dispatcher,
}

impl File {
    pub fn port(&self) -> usize {
        self.port
    }
}

impl Drop for File {
    fn drop(&mut self) {
        close(self.port);
    }
}

/// Opens port `index` for process `pid`: STATUS_ACCESS_DENIED while
/// another handle has it. The line is set up as the settings say (they
/// stay from the last open), the queue emptied, the errors and the event
/// mask cleared.
pub fn open(index: usize, pid: u64) -> Result<ObjectRef, NtStatus> {
    let note = {
        let mut ports = PORTS.lock();
        let port = ports.get_mut(index).ok_or(NtStatus::NO_SUCH_DEVICE)?;
        if let Some(owner) = port.owner {
            let name = port.name;
            drop(ports);
            log!(info, "serial: {name}: open by pid {pid} refused: pid {owner} has it open");
            event("refused", name, pid, format_args!(r#","owner":{owner}"#));
            return Err(NtStatus::ACCESS_DENIED);
        }
        port.program_line()?;
        port.wr(uart::FCR, uart::FCR_ON);
        // Whatever a UART held from before is not this open's.
        let _ = port.rd(uart::LSR);
        let _ = port.rd(uart::DATA);
        port.rx.clear();
        port.errors = 0;
        port.logged_errors = 0;
        port.mask = 0;
        port.history = 0;
        port.tx_busy = false;
        port.stats = Stats::default();
        port.reads = 0;
        port.writes = 0;
        port.apply_flow_lines();
        let _ = port.read_lines();
        port.owner = Some(pid);
        port.logged = Some(port.settings());
        (port.name, Describe(port.settings(), port.mcr).to_string_note(), port.msr)
    };
    let (name, settings, msr) = note;
    if let Some(kick) = KICK.lock().as_ref() {
        wait::set_signal(kick, 1);
    }
    let file = File { port: index, dispatcher: Dispatcher::new(1) };
    let object = KObject::new(ObjectBody::SerialFile(file)).map_err(|_| NtStatus::NO_MEMORY)?;
    log!(info, "serial: {name} opened by pid {pid}: {settings}, lines {}", Lines(msr));
    event("open", name, pid, format_args!(r#","lines":{msr}"#));
    Ok(object)
}

/// A settings description that fits a log line without allocating.
struct Note {
    buf: [u8; 160],
    len: usize,
}

impl fmt::Write for Note {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(core::str::from_utf8(&self.buf[..self.len]).unwrap_or("?"))
    }
}

impl Describe {
    fn to_string_note(&self) -> Note {
        let mut note = Note { buf: [0; 160], len: 0 };
        let _ = fmt::write(&mut note, format_args!("{self}"));
        note
    }
}

/// The modem lines that are on: "CTS DSR DCD", or "none".
struct Lines(u8);

impl fmt::Display for Lines {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut any = false;
        for (bit, name) in [
            (uart::MSR_CTS, "CTS"),
            (uart::MSR_DSR, "DSR"),
            (uart::MSR_RI, "RI"),
            (uart::MSR_DCD, "DCD"),
        ] {
            if self.0 & bit != 0 {
                if any {
                    f.write_str(" ")?;
                }
                f.write_str(name)?;
                any = true;
            }
        }
        if !any {
            f.write_str("none")?;
        }
        Ok(())
    }
}

/// The handle's close: DTR and RTS drop, the port is free again.
fn close(index: usize) {
    let note = {
        let mut ports = PORTS.lock();
        let Some(port) = ports.get_mut(index) else { return };
        let Some(pid) = port.owner.take() else { return };
        port.set_mcr(0);
        port.brk = false;
        let _ = port.program_line();
        let settings = port.take_settings_note().map(|s| Describe(s, 0).to_string_note());
        (port.name, pid, port.stats, port.rx.len(), port.reads, port.writes, settings)
    };
    let (name, pid, s, unread, reads, writes, settings) = note;
    if let Some(settings) = settings {
        log!(info, "serial: {name}: {settings} (set by pid {pid})");
    }
    log!(
        info,
        "serial: {name} closed by pid {pid}: {} bytes received in {reads} reads ({unread} unread), {} sent in {writes} writes; errors: {} overrun, {} parity, {} framing, {} breaks, {} bytes lost to a full queue",
        s.received,
        s.sent,
        s.overrun,
        s.parity,
        s.framing,
        s.breaks,
        s.queue_overrun
    );
    event(
        "close",
        name,
        pid,
        format_args!(
            r#","received":{},"sent":{},"unread":{unread},"overrun":{},"parity":{},"framing":{},"breaks":{},"queue_overrun":{}"#,
            s.received, s.sent, s.overrun, s.parity, s.framing, s.breaks, s.queue_overrun
        ),
    );
}

/// The poll thread: every millisecond while a port is open; asleep on
/// KICK while none is.
fn poll_thread(_: usize) {
    let Some(kick) = KICK.lock().clone() else { return };
    loop {
        let mut any = false;
        let count = PORTS.lock().len();
        for index in 0..count {
            let report = {
                let mut ports = PORTS.lock();
                let Some(port) = ports.get_mut(index) else { continue };
                let Some(pid) = port.owner else { continue };
                any = true;
                let polled = port.poll();
                let new_errors = u32::from(polled.lsr) & !port.logged_errors;
                port.logged_errors |= u32::from(polled.lsr);
                (port.name, pid, polled, new_errors, port.msr, port.stats)
            };
            report_poll(report);
        }
        if any {
            platform::sleep_ms(1);
            continue;
        }
        // Nothing open: sleep until an open. Reset under the ports' lock,
        // which `open` sets an owner under before it signals.
        {
            let ports = PORTS.lock();
            if ports.iter().any(|p| p.owner.is_some()) {
                continue;
            }
            // lint(event-reset): cleared under the ports' lock after
            // seeing no port open, and `open` signals it after setting an
            // owner under that lock, so an open after this is never missed.
            wait::set_signal(&kick, 0);
        }
        let _ = wait::wait_for_alertable(
            core::slice::from_ref(&kick),
            false,
            Timeout::Infinite,
            false,
            WaitReason::Executive,
        );
    }
}

/// Logs and reports what one poll of a port saw: each kind of line error
/// once per open in the log (every one an event), modem line changes,
/// a full queue.
fn report_poll((name, pid, polled, new_errors, msr, stats): (&str, u64, Polled, u32, u8, Stats)) {
    if polled.lsr != 0 {
        let kinds = [
            (uart::LSR_OVERRUN, "overrun"),
            (uart::LSR_PARITY, "parity"),
            (uart::LSR_FRAMING, "framing"),
            (uart::LSR_BREAK, "break"),
        ];
        for (bit, kind) in kinds {
            if polled.lsr & bit == 0 {
                continue;
            }
            event("error", name, pid, format_args!(r#","kind":"{kind}""#));
            if new_errors & u32::from(bit) != 0 {
                log!(
                    warn,
                    "serial: {name}: a {kind} error (the first this open; {} overruns, {} parity, {} framing, {} breaks so far; each is an events=serial event)",
                    stats.overrun,
                    stats.parity,
                    stats.framing,
                    stats.breaks
                );
            }
        }
    }
    if polled.queue_full > 0 {
        event(
            "error",
            name,
            pid,
            format_args!(r#","kind":"queue full","lost":{}"#, polled.queue_full),
        );
        if stats.queue_overrun == polled.queue_full {
            log!(
                warn,
                "serial: {name}: the input queue is full: {} bytes lost (pid {pid} does not read; SetupComm makes it larger)",
                polled.queue_full
            );
        }
    }
    if polled.lines_changed {
        log!(info, "serial: {name}: lines now {}", Lines(msr));
        event("lines", name, pid, format_args!(r#","lines":{msr}"#));
    }
}

/// A thread's registration in a port's waiters, undone when dropped.
struct Waiter {
    port: usize,
    slot: usize,
    event: ObjectRef,
}

impl Waiter {
    fn new(port: usize) -> Result<Waiter, NtStatus> {
        let event = new_event()?;
        let slot =
            PORTS.lock().get_mut(port).ok_or(NtStatus::NO_SUCH_DEVICE)?.add_waiter(&event)?;
        Ok(Waiter { port, slot, event })
    }

    /// Clears the event (under the ports' lock, before the caller checks
    /// its condition under it).
    fn arm(&self) {
        // lint(event-reset): cleared under the ports' lock, which the
        // caller holds and checks its condition under; every change to a
        // port signals its waiters under that lock, so a change after
        // this is never missed.
        wait::set_signal(&self.event, 0);
    }

    /// Waits until signaled or tick `until`; Err for a thread being
    /// ended.
    fn wait(&self, until: Option<u64>) -> Result<(), NtStatus> {
        let timeout = until.map_or(Timeout::Infinite, Timeout::Tick);
        let status = wait::wait_for_alertable(
            core::slice::from_ref(&self.event),
            false,
            timeout,
            false,
            WaitReason::Executive,
        );
        if status == NtStatus::THREAD_IS_TERMINATING { Err(status) } else { Ok(()) }
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        let removed = PORTS.lock().get_mut(self.port).and_then(|p| p.waiters[self.slot].take());
        drop(removed);
    }
}

fn ms_to_ticks(ms: u64) -> u64 {
    ms.saturating_mul(platform::TICK_HZ).div_ceil(1000)
}

fn ticks_to_ms(ticks: u64) -> u64 {
    ticks.saturating_mul(1000) / platform::TICK_HZ
}

/// Logs the settings if they changed since they were last logged (at
/// the first request that uses the line after a change).
fn log_settings(index: usize) {
    let note = {
        let mut ports = PORTS.lock();
        let Some(port) = ports.get_mut(index) else { return };
        let pid = port.owner.unwrap_or(0);
        let mcr = port.mcr;
        port.take_settings_note().map(|s| (port.name, pid, Describe(s, mcr).to_string_note(), s))
    };
    if let Some((name, pid, text, s)) = note {
        log!(info, "serial: {name}: {text} (set by pid {pid})");
        event(
            "settings",
            name,
            pid,
            format_args!(
                r#","baud":{},"line":"{}","control":{},"replace":{}"#,
                s.baud, s.line, s.flow.control, s.flow.replace
            ),
        );
    }
}

/// NtReadFile: up to `want` bytes, handed to `deliver` as they are
/// taken, under the port's timeouts. The status (SUCCESS, TIMEOUT,
/// CANCELLED for a purge or an error with fAbortOnError) and the bytes
/// read.
pub fn read(
    file: &File,
    want: usize,
    deliver: &mut dyn FnMut(&[u8]) -> Result<(), NtStatus>,
) -> (NtStatus, usize) {
    log_settings(file.port);
    if want == 0 {
        return (NtStatus::SUCCESS, 0);
    }
    let waiter = match Waiter::new(file.port) {
        Ok(w) => w,
        Err(e) => return (e, 0),
    };
    let start = platform::ticks();
    let (generation, timeouts) = match PORTS.lock().get_mut(file.port) {
        Some(p) => {
            p.reads = p.reads.wrapping_add(1);
            (p.rx_gen, p.timeouts)
        }
        None => return (NtStatus::NO_SUCH_DEVICE, 0),
    };
    let (mut got, mut last) = (0usize, None);
    let mut chunk = [0u8; 256];
    loop {
        let (n, step) = {
            let mut ports = PORTS.lock();
            let Some(port) = ports.get_mut(file.port) else {
                return (NtStatus::NO_SUCH_DEVICE, got);
            };
            if port.rx_gen != generation
                || (port.flow.control & ERROR_ABORT != 0 && port.errors != 0)
            {
                (0, Step::Done(NtStatus::CANCELLED))
            } else {
                waiter.arm();
                let room = (want - got).min(chunk.len());
                let n = port.rx.take(&mut chunk[..room]);
                let now = ticks_to_ms(platform::ticks() - start);
                if n > 0 {
                    last = Some(now);
                }
                (n, timeouts.read_step(want as u64, (got + n) as u64, now, last))
            }
        };
        if n > 0 {
            if let Err(e) = deliver(&chunk[..n]) {
                return (e, got);
            }
            got += n;
        }
        match step {
            Step::Done(status) => return (status, got),
            // More may be there already (the chunk was full).
            Step::Wait(_) if n == chunk.len() => {}
            Step::Wait(until) => {
                if let Err(e) = waiter.wait(until.map(|ms| start + ms_to_ticks(ms))) {
                    return (e, got);
                }
            }
        }
    }
}

/// Where a write's bytes come from: `fetch(offset, buf)` fills `buf`
/// with the bytes at `offset` of what is written.
pub type Fetch<'a> = dyn FnMut(usize, &mut [u8]) -> Result<(), NtStatus> + 'a;

/// NtWriteFile: `len` bytes, fetched with `fetch(offset, buf)`, into the
/// transmit FIFO as it empties, while no output handshake holds it,
/// under the write timeouts. The status and the bytes written.
pub fn write(file: &File, len: usize, fetch: &mut Fetch<'_>) -> (NtStatus, usize) {
    log_settings(file.port);
    if len == 0 {
        return (NtStatus::SUCCESS, 0);
    }
    let waiter = match Waiter::new(file.port) {
        Ok(w) => w,
        Err(e) => return (e, 0),
    };
    let start = platform::ticks();
    let (generation, deadline) = match PORTS.lock().get_mut(file.port) {
        Some(p) => {
            p.writes = p.writes.wrapping_add(1);
            (p.tx_gen, p.timeouts.write_deadline(len as u64).map(|ms| start + ms_to_ticks(ms)))
        }
        None => return (NtStatus::NO_SUCH_DEVICE, 0),
    };
    let mut sent = 0;
    let mut chunk = [0u8; uart::FIFO];
    let mut have = 0;
    loop {
        if have == 0 {
            have = (len - sent).min(chunk.len());
            if let Err(e) = fetch(sent, &mut chunk[..have]) {
                return (e, sent);
            }
        }
        let status = {
            let mut ports = PORTS.lock();
            let Some(port) = ports.get_mut(file.port) else {
                return (NtStatus::NO_SUCH_DEVICE, sent);
            };
            if port.tx_gen != generation
                || (port.flow.control & ERROR_ABORT != 0 && port.errors != 0)
            {
                Some(NtStatus::CANCELLED)
            } else {
                waiter.arm();
                let _ = port.read_lines();
                if port.hold() == 0 && port.rd(uart::LSR) & uart::LSR_THR_EMPTY != 0 {
                    for &b in &chunk[..have] {
                        port.wr(uart::DATA, b);
                    }
                    port.tx_busy = true;
                    port.stats.sent = port.stats.sent.wrapping_add(have as u32);
                    sent += have;
                    have = 0;
                }
                None
            }
        };
        if let Some(status) = status {
            return (status, sent);
        }
        if sent == len {
            return (NtStatus::SUCCESS, sent);
        }
        if have == 0 {
            continue;
        }
        let now = platform::ticks();
        if deadline.is_some_and(|d| now >= d) {
            return (NtStatus::TIMEOUT, sent);
        }
        // The FIFO drains in about a millisecond at 115200 baud: look
        // again at the next tick (sooner if a purge or a line change
        // wakes this).
        let next = now + 1;
        if let Err(e) = waiter.wait(Some(deadline.map_or(next, |d| d.min(next)))) {
            return (e, sent);
        }
    }
}

/// NtFlushBuffersFile: returns once everything written has left the
/// UART (its FIFO and shift register are empty).
pub fn flush(file: &File) -> NtStatus {
    let waiter = match Waiter::new(file.port) {
        Ok(w) => w,
        Err(e) => return e,
    };
    loop {
        {
            let ports = PORTS.lock();
            let Some(port) = ports.get(file.port) else { return NtStatus::NO_SUCH_DEVICE };
            waiter.arm();
            if port.rd(uart::LSR) & uart::LSR_IDLE != 0 {
                return NtStatus::SUCCESS;
            }
        }
        if let Err(e) = waiter.wait(Some(platform::ticks() + 1)) {
            return e;
        }
    }
}

/// An IOCTL's answer: its bytes (at most a SERIAL_COMMPROP's 64).
pub struct Answer {
    buf: [u8; 64],
    len: usize,
}

impl Answer {
    fn none() -> Answer {
        Answer { buf: [0; 64], len: 0 }
    }

    fn of(bytes: &[u8]) -> Answer {
        let mut a = Answer::none();
        a.buf[..bytes.len()].copy_from_slice(bytes);
        a.len = bytes.len();
        a
    }

    fn u32(v: u32) -> Answer {
        Answer::of(&v.to_le_bytes())
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// The input an IOCTL needs: STATUS_BUFFER_TOO_SMALL if it is shorter.
fn input(input: &[u8], len: usize) -> Result<&[u8], NtStatus> {
    input.get(..len).ok_or(NtStatus::BUFFER_TOO_SMALL)
}

/// An IOCTL_SERIAL_* request on the port `file` opened (`out_len`: the
/// room for the answer). WAIT_ON_MASK blocks until an event in the mask
/// comes or the mask is changed.
pub fn control(file: &File, code: u32, data: &[u8], out_len: usize) -> Result<Answer, NtStatus> {
    let mut after = After::default();
    let answer = control_answer(file, code, data, &mut after);
    // What the request reports, now that the ports' lock is let go.
    for (service, what, detail) in after.ledger.into_iter().flatten() {
        super::ledger::record(service, what, detail);
    }
    if let Some(t) = after.timeouts {
        event(
            "timeouts",
            after.name,
            after.pid,
            format_args!(
                r#","read_interval":{},"read_multiplier":{},"read_constant":{},"write_multiplier":{},"write_constant":{}"#,
                t.read_interval,
                t.read_multiplier,
                t.read_constant,
                t.write_multiplier,
                t.write_constant
            ),
        );
    }
    if let Some(flags) = after.purge {
        event("purge", after.name, after.pid, format_args!(r#","flags":{flags}"#));
    }
    let answer = answer?;
    if answer.len > out_len {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    Ok(answer)
}

/// What a request reports once the ports' lock is let go: ledger rows
/// and events.
#[derive(Default)]
struct After {
    name: &'static str,
    pid: u64,
    ledger: [Option<(&'static str, &'static str, u64)>; 2],
    timeouts: Option<Timeouts>,
    purge: Option<u32>,
}

fn control_answer(
    file: &File,
    code: u32,
    data: &[u8],
    after: &mut After,
) -> Result<Answer, NtStatus> {
    if code == IOCTL_SERIAL_WAIT_ON_MASK {
        return wait_on_mask(file);
    }
    let mut ports = PORTS.lock();
    let port = ports.get_mut(file.port).ok_or(NtStatus::NO_SUCH_DEVICE)?;
    after.pid = port.owner.unwrap_or(0);
    after.name = port.name;
    let answer = match code {
        IOCTL_SERIAL_SET_BAUD_RATE => {
            let baud = u32_at(input(data, 4)?, 0);
            uart::divisor(baud)?;
            port.baud = baud;
            port.program_line()?;
            Answer::none()
        }
        IOCTL_SERIAL_GET_BAUD_RATE => Answer::u32(port.baud),
        IOCTL_SERIAL_SET_LINE_CONTROL => {
            let b = input(data, 3)?;
            let line = LineControl { stop: b[0], parity: b[1], bits: b[2] };
            line.lcr()?;
            port.line = line;
            port.program_line()?;
            Answer::none()
        }
        IOCTL_SERIAL_GET_LINE_CONTROL => {
            Answer::of(&[port.line.stop, port.line.parity, port.line.bits])
        }
        IOCTL_SERIAL_SET_HANDFLOW => {
            let b = input(data, 16)?;
            let flow = HandFlow {
                control: u32_at(b, 0),
                replace: u32_at(b, 4),
                xon_limit: u32_at(b, 8) as i32,
                xoff_limit: u32_at(b, 12) as i32,
            };
            let queue = port.rx.capacity() as i64;
            if flow.control & CONTROL_INVALID != 0
                || flow.replace & FLOW_INVALID != 0
                || flow.control & DTR_MASK == DTR_MASK
                || !(0..=queue).contains(&i64::from(flow.xon_limit))
                || !(0..=queue).contains(&i64::from(flow.xoff_limit))
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if flow.replace & (AUTO_TRANSMIT | AUTO_RECEIVE) != 0 {
                let row = ("serial", "XON/XOFF flow control (not done)", u64::from(flow.replace));
                after.ledger[0] = Some(row);
            }
            if flow.replace & RTS_MASK == TRANSMIT_TOGGLE {
                let row =
                    ("serial", "RTS toggled while sending (not done)", u64::from(flow.replace));
                after.ledger[1] = Some(row);
            }
            port.flow = flow;
            port.apply_flow_lines();
            Answer::none()
        }
        IOCTL_SERIAL_GET_HANDFLOW => {
            let f = port.flow;
            let mut b = [0u8; 16];
            for (i, v) in [f.control, f.replace, f.xon_limit as u32, f.xoff_limit as u32]
                .into_iter()
                .enumerate()
            {
                b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
            }
            Answer::of(&b)
        }
        IOCTL_SERIAL_SET_CHARS => {
            let b = input(data, 6)?;
            let mut chars = [0u8; 6];
            chars.copy_from_slice(b);
            // XonChar and XoffChar must differ (XON/XOFF could not be told apart).
            if chars[4] == chars[5] {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            port.chars = Chars(chars);
            Answer::none()
        }
        IOCTL_SERIAL_GET_CHARS => Answer::of(&port.chars.0),
        IOCTL_SERIAL_SET_TIMEOUTS => {
            let mut b = [0u8; Timeouts::LEN];
            b.copy_from_slice(input(data, Timeouts::LEN)?);
            let t = Timeouts::from_bytes(&b);
            if !t.valid() {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if t != port.timeouts {
                after.timeouts = Some(t);
            }
            port.timeouts = t;
            Answer::none()
        }
        IOCTL_SERIAL_GET_TIMEOUTS => Answer::of(&port.timeouts.to_bytes()),
        IOCTL_SERIAL_SET_QUEUE_SIZE => {
            let b = input(data, 8)?;
            let want = u32_at(b, 0) as usize;
            if want > QUEUE_MAX {
                return Err(NtStatus::INSUFFICIENT_RESOURCES);
            }
            // The queue only grows (what the driver keeps is its choice).
            if want > port.rx.capacity() {
                port.rx.resize(want)?;
            }
            Answer::none()
        }
        IOCTL_SERIAL_SET_DTR | IOCTL_SERIAL_CLR_DTR => {
            if port.flow.control & DTR_MASK == DTR_HANDSHAKE {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            port.set_line_bit(uart::MCR_DTR, code == IOCTL_SERIAL_SET_DTR);
            Answer::none()
        }
        IOCTL_SERIAL_SET_RTS | IOCTL_SERIAL_CLR_RTS => {
            if matches!(port.flow.replace & RTS_MASK, RTS_HANDSHAKE | TRANSMIT_TOGGLE) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            port.set_line_bit(uart::MCR_RTS, code == IOCTL_SERIAL_SET_RTS);
            Answer::none()
        }
        IOCTL_SERIAL_GET_DTRRTS => {
            Answer::u32(u32::from(port.mcr & (uart::MCR_DTR | uart::MCR_RTS)))
        }
        IOCTL_SERIAL_GET_MODEM_CONTROL => Answer::u32(u32::from(port.mcr)),
        IOCTL_SERIAL_SET_MODEM_CONTROL => {
            let mcr = u32_at(input(data, 4)?, 0);
            port.set_mcr(mcr as u8 & uart::MCR_SETTABLE);
            Answer::none()
        }
        IOCTL_SERIAL_SET_FIFO_CONTROL => {
            let fcr = u32_at(input(data, 4)?, 0);
            port.wr(uart::FCR, fcr as u8);
            Answer::none()
        }
        IOCTL_SERIAL_SET_BREAK_ON | IOCTL_SERIAL_SET_BREAK_OFF => {
            port.brk = code == IOCTL_SERIAL_SET_BREAK_ON;
            port.program_line()?;
            Answer::none()
        }
        IOCTL_SERIAL_GET_MODEMSTATUS => {
            let _ = port.read_lines();
            Answer::u32(u32::from(port.msr))
        }
        IOCTL_SERIAL_GET_COMMSTATUS => {
            let _ = port.read_lines();
            // SERIAL_STATUS: Errors (taken), HoldReasons, AmountInInQueue,
            // AmountInOutQueue (writes complete in the FIFO: none
            // queued), EofReceived, WaitForImmediate.
            let mut b = [0u8; 20];
            let errors = core::mem::take(&mut port.errors);
            for (i, v) in [errors, port.hold(), port.rx.len() as u32, 0].into_iter().enumerate() {
                b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
            }
            Answer::of(&b[..18])
        }
        IOCTL_SERIAL_GET_WAIT_MASK => Answer::u32(port.mask),
        IOCTL_SERIAL_SET_WAIT_MASK => {
            let mask = u32_at(input(data, 4)?, 0);
            if mask & !EV_ALL != 0 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            // A wait in progress ends with no events; history starts over.
            port.mask = mask;
            port.history = 0;
            port.wait_gen = port.wait_gen.wrapping_add(1);
            port.wake_all();
            Answer::none()
        }
        IOCTL_SERIAL_PURGE => {
            let flags = u32_at(input(data, 4)?, 0);
            if flags == 0
                || flags & !(PURGE_TXABORT | PURGE_RXABORT | PURGE_TXCLEAR | PURGE_RXCLEAR) != 0
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if flags & PURGE_TXABORT != 0 {
                port.tx_gen = port.tx_gen.wrapping_add(1);
            }
            if flags & PURGE_RXABORT != 0 {
                port.rx_gen = port.rx_gen.wrapping_add(1);
            }
            if flags & PURGE_TXCLEAR != 0 {
                port.wr(uart::FCR, uart::FCR_ON | uart::FCR_CLEAR_TX);
            }
            if flags & PURGE_RXCLEAR != 0 {
                port.rx.clear();
                port.wr(uart::FCR, uart::FCR_ON | uart::FCR_CLEAR_RX);
            }
            port.wake_all();
            after.purge = Some(flags);
            Answer::none()
        }
        IOCTL_SERIAL_IMMEDIATE_CHAR => {
            let b = input(data, 1)?[0];
            if port.hold() != 0 || port.rd(uart::LSR) & uart::LSR_THR_EMPTY == 0 {
                // The FIFO is busy or held: Windows queues it ahead of the
                // writes; here it is refused (the program retries).
                return Err(NtStatus::DEVICE_BUSY);
            }
            port.wr(uart::DATA, b);
            port.tx_busy = true;
            port.stats.sent = port.stats.sent.wrapping_add(1);
            Answer::none()
        }
        IOCTL_SERIAL_RESET_DEVICE | IOCTL_SERIAL_CLEAR_STATS => {
            if code == IOCTL_SERIAL_CLEAR_STATS {
                port.stats = Stats::default();
            }
            Answer::none()
        }
        IOCTL_SERIAL_GET_STATS => {
            let s = port.stats;
            let mut b = [0u8; 24];
            for (i, v) in [s.received, s.sent, s.framing, s.overrun, s.queue_overrun, s.parity]
                .into_iter()
                .enumerate()
            {
                b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
            }
            Answer::of(&b)
        }
        IOCTL_SERIAL_GET_PROPERTIES => Answer::of(&properties(port.rx.capacity() as u32)),
        IOCTL_SERIAL_CONFIG_SIZE => Answer::u32(0),
        _ => {
            after.ledger[0] = Some(("NtDeviceIoControlFile", "serial", u64::from(code)));
            return Err(if matches!(code, IOCTL_SERIAL_SET_XOFF | IOCTL_SERIAL_SET_XON) {
                NtStatus::NOT_SUPPORTED
            } else {
                NtStatus::INVALID_DEVICE_REQUEST
            });
        }
    };
    Ok(answer)
}

/// SERIAL_COMMPROP (GetCommProperties' COMMPROP): an RS-232 port whose
/// rates are the 16550's (any whose divisor comes within 1%: user
/// rates), 5 to 8 data bits, every parity and stop setting, the
/// handshakes and both kinds of timeout. Not XON/XOFF, not done.
fn properties(rx_queue: u32) -> [u8; 64] {
    const BAUDS: u32 = 0x0002_7fff | 0x1000_0000; // 75 to 115200 (not 128K, 56K), SERIAL_BAUD_USER
    let mut b = [0u8; 64];
    b[0..2].copy_from_slice(&64u16.to_le_bytes()); // PacketLength
    b[2..4].copy_from_slice(&2u16.to_le_bytes()); // PacketVersion
    let words: [(usize, u32); 11] = [
        (4, 1),            // ServiceMask: SERIAL_SP_SERIALCOMM
        (8, 0),            // Reserved1
        (12, 0),           // MaxTxQueue: no limit
        (16, 0),           // MaxRxQueue: no limit
        (20, 0x1000_0000), // MaxBaud: BAUD_USER
        (24, 1),           // ProvSubType: SERIAL_SP_RS232
        // ProvCapabilities: DTR/DSR, RTS/CTS, CD, parity check, total
        // and interval timeouts, special characters.
        (28, 0x01 | 0x02 | 0x04 | 0x08 | 0x40 | 0x80 | 0x100),
        (32, 0x7f), // SettableParams: everything
        (36, BAUDS),
        (44, 0),        // CurrentTxQueue
        (48, rx_queue), // CurrentRxQueue
    ];
    for (at, v) in words {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    b[40..42].copy_from_slice(&0x000fu16.to_le_bytes()); // SettableData: 5-8 bits
    b[42..44].copy_from_slice(&0x1f07u16.to_le_bytes()); // SettableStopParity
    b
}

/// WAIT_ON_MASK: the events of the mask that came (at once if some
/// came since the last wait), 0 when the mask is changed meanwhile;
/// STATUS_INVALID_PARAMETER with no mask or a wait already waiting.
fn wait_on_mask(file: &File) -> Result<Answer, NtStatus> {
    let waiter = Waiter::new(file.port)?;
    let generation = {
        let mut ports = PORTS.lock();
        let port = ports.get_mut(file.port).ok_or(NtStatus::NO_SUCH_DEVICE)?;
        if port.mask == 0 || port.event_waiting {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        port.event_waiting = true;
        port.wait_gen
    };
    let result = loop {
        {
            let mut ports = PORTS.lock();
            let Some(port) = ports.get_mut(file.port) else { break Err(NtStatus::NO_SUCH_DEVICE) };
            waiter.arm();
            if port.wait_gen != generation {
                break Ok(0);
            }
            if port.history != 0 {
                break Ok(core::mem::take(&mut port.history));
            }
        }
        if let Err(e) = waiter.wait(None) {
            break Err(e);
        }
    };
    if let Some(port) = PORTS.lock().get_mut(file.port) {
        port.event_waiting = false;
    }
    result.map(Answer::u32)
}

/// Whether the machine has a serial port (the state dump then lists them).
pub fn any() -> bool {
    PORTS.try_lock().is_none_or(|p| !p.is_empty())
}

/// The state dump's line: each port, its settings, queue, lines, errors
/// and who waits in it.
pub struct Summary;

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(ports) = PORTS.try_lock() else { return f.write_str("(lock held)") };
        for (i, p) in ports.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            write!(
                f,
                "{} (\\Device\\Serial{}, I/O {:#x}, IRQ {} polled) ",
                p.name, p.unit, p.base, p.irq
            )?;
            match p.owner {
                Some(pid) => write!(f, "open by pid {pid}")?,
                None => f.write_str("closed")?,
            }
            write!(
                f,
                ": {}, lines {}, {} of {} bytes queued, {} received, {} sent, errors {:#x} (overrun {}, parity {}, framing {}, breaks {}, queue full {}), mask {:#x} history {:#x}, {} waiting{}",
                Describe(p.settings(), p.mcr),
                Lines(p.msr),
                p.rx.len(),
                p.rx.capacity(),
                p.stats.received,
                p.stats.sent,
                p.errors,
                p.stats.overrun,
                p.stats.parity,
                p.stats.framing,
                p.stats.breaks,
                p.stats.queue_overrun,
                p.mask,
                p.history,
                p.waiters.iter().flatten().count(),
                if p.event_waiting { " (one in WaitCommEvent)" } else { "" }
            )?;
            let t = p.timeouts;
            write!(
                f,
                ", timeouts {}/{}/{} write {}/{}",
                t.read_interval,
                t.read_multiplier,
                t.read_constant,
                t.write_multiplier,
                t.write_constant
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn the_ioctl_codes_are_ntddser_h() {
        assert_eq!(IOCTL_SERIAL_SET_BAUD_RATE, 0x001b_0004);
        assert_eq!(IOCTL_SERIAL_WAIT_ON_MASK, 0x001b_0048);
        assert_eq!(IOCTL_SERIAL_GET_COMMSTATUS, 0x001b_006c);
        assert_eq!(IOCTL_SERIAL_SET_FIFO_CONTROL, 0x001b_009c);
    }

    #[test]
    fn commprop_is_64_bytes_with_the_queue_and_rs232() {
        let p = properties(4096);
        assert_eq!(u16::from_le_bytes([p[0], p[1]]), 64); // wPacketLength
        assert_eq!(u16::from_le_bytes([p[2], p[3]]), 2); // wPacketVersion
        assert_eq!(u32_at(&p, 24), 1); // dwProvSubType: PST_RS232
        assert_eq!(u32_at(&p, 48), 4096); // dwCurrentRxQueue
        assert_eq!(u16::from_le_bytes([p[40], p[41]]), 0x000f); // 5 to 8 data bits
    }

    #[test]
    fn com_names_number_the_devices_from_zero() {
        assert_eq!(com_number("COM2"), Some(2));
        assert_eq!(com_number("LPT1"), None);
    }

    #[test]
    fn the_settings_line_says_what_is_not_done() {
        let flow = HandFlow {
            control: DTR_CONTROL | CTS_HANDSHAKE,
            replace: AUTO_TRANSMIT,
            xon_limit: 0,
            xoff_limit: 0,
        };
        let s = Settings { baud: 115_200, line: LineControl::DEFAULT, flow };
        let text = Describe(s, uart::MCR_DTR).to_string();
        assert_eq!(text, "115200 baud 8N1, DTR on, RTS off, flow CTS XON/XOFF (not done)");
        assert_eq!(Describe(s, 0).to_string_note().to_string(), Describe(s, 0).to_string());
    }

    #[test]
    fn lines_name_the_modem_status_bits() {
        assert_eq!(Lines(uart::MSR_CTS | uart::MSR_DCD).to_string(), "CTS DCD");
        assert_eq!(Lines(0).to_string(), "none");
    }
}
