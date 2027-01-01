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
//! **interrupt driven**: its ISA IRQ is routed through the I/O APIC
//! (`arch::x86_64::ioapic`) when the port is published, and unmasked
//! with IER's four causes (received data, transmitter empty, line
//! status, modem status) and MCR's OUT2 only while the port is open.
//! The interrupt (`on_interrupt`, `Port::interrupt`) serves each cause
//! IIR names: what came goes into the port's input queue (`ring`), line
//! errors and modem line changes are noted, the transmit FIFO is fed
//! from pending writes, and waiters are woken; the `serial` kernel
//! thread then reports what the interrupt saw and completes the
//! requests it made ready. A USB adapter (`Usb`) has no interrupt (the
//! xHCI driver has no interrupter): the thread polls its port every
//! millisecond while it is open, the stopgap ROADMAP's "Known issues
//! and stopgaps" names. With nothing to poll the thread sleeps on
//! `KICK` until the next request's deadline.
//!
//! **Requests on a synchronous handle complete in their call**: a read
//! waits there under its timeouts, a write until its bytes are in the
//! FIFO, WaitCommEvent until an event in the mask comes. **On an
//! overlapped handle they pend** (`start`): one that cannot complete at
//! once returns STATUS_PENDING and is kept on the port (at most
//! `PENDING`), and completes later through `notify` (the
//! IO_STATUS_BLOCK, the event, the completion port, the APC) when its
//! bytes come, its timeouts end or its event fires; CancelIo(Ex)
//! (`cancel`), PurgeComm's aborts, SetCommMask (a wait completes with
//! mask 0) and the close end it early.
//!
//! **Names**: `\Device\Serial<n>` or `\Device\USBSER<nnn>`, the DOS
//! name `COM<n>`, a SERIALCOMM value, and a Ports-class device with a
//! COMPORT interface in the Plug and Play tree (`pnp`), which SetupAPI
//! lists; all of them go when a USB adapter does.
//!
//! **Observability**: each open, refusal and close (with the bytes each
//! way and the errors) and the settings in effect are logged (`serial:`
//! lines) and are `events=serial` events with line errors (overrun,
//! parity, framing, break, a full queue), modem line changes and each
//! request that pends, completes or is cancelled; the close line counts
//! the interrupts by cause; the
//! state dump has every port (`Summary`); XON/XOFF received and sent
//! (and SETXOFF, SETXON) are `serial:` lines and `flow` events; what is
//! not done (RTS toggling, IOCTLs gala lacks) is in the ledger.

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

pub mod pnp;
pub mod ring;
pub mod timeouts;
pub mod transport;
pub mod uart;

use alloc::vec::Vec;
use core::fmt;

use super::notify::Request;
use super::object::{Event, EventType, KObject, ObjectBody, ObjectRef};
use super::platform;
use super::status::NtStatus;
use super::wait::{self, Dispatcher, Timeout, WaitReason};
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;
use ring::Ring;
use timeouts::{Step, Timeouts};
use transport::{GONE, Transport, Where};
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
/// SERIAL_XOFF_CONTINUE (FlowReplace): keep sending after sending XOFF.
const XOFF_CONTINUE: u32 = 0x8000_0000;

/// SERIAL_TX_WAITING_FOR_* (COMSTAT's fCtsHold, fDsrHold, fRlsdHold).
const HOLD_CTS: u32 = 0x01;
const HOLD_DSR: u32 = 0x02;
const HOLD_DCD: u32 = 0x04;
/// SERIAL_TX_WAITING_FOR_XON and SERIAL_TX_WAITING_XOFF_SENT.
const HOLD_XON: u32 = 0x08;
const HOLD_XOFF_SENT: u32 = 0x10;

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
/// How often one pass repeats the poll of a USB adapter that has more: 4 KiB
/// a millisecond, which is more than full speed USB carries.
const POLL_ROUNDS: usize = 16;
/// Threads blocked in one port's requests at once, at most.
const WAITERS: usize = 8;
/// Requests pending on one port at once (an overlapped handle's), at
/// most: STATUS_INSUFFICIENT_RESOURCES beyond.
const PENDING: usize = 16;
/// Causes taken in one interrupt, at most, before the UART's line is
/// raised again (`transport::Uart::retrigger`) and the handler returns.
const IRQ_ROUNDS: u32 = 32;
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
    fn xon(&self) -> u8 {
        self.0[4]
    }
    fn xoff(&self) -> u8 {
        self.0[5]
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

/// A UART's interrupts, by what IIR said each was for (one interrupt
/// may serve several causes), during the current open.
#[derive(Clone, Copy, Default)]
struct IrqCounts {
    /// Interrupts taken.
    total: u32,
    received: u32,
    transmit: u32,
    line: u32,
    modem: u32,
    /// Taken with nothing pending in IIR (spurious, or already served).
    none: u32,
    /// Ended with a cause still pending after IRQ_ROUNDS: the line was
    /// raised again (`transport::Uart::retrigger`).
    retriggered: u32,
}

impl fmt::Display for IrqCounts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} interrupts ({} receive, {} transmit, {} line status, {} modem status, {} with nothing pending, {} raised again)",
            self.total,
            self.received,
            self.transmit,
            self.line,
            self.modem,
            self.none,
            self.retriggered
        )
    }
}

/// XON/XOFF characters received and sent (software flow control), and
/// the requests that paused or resumed sending (SET_XOFF, SET_XON).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct FlowCounts {
    xoff_received: u32,
    xon_received: u32,
    xoff_sent: u32,
    xon_sent: u32,
    set_xoff: u32,
    set_xon: u32,
}

impl FlowCounts {
    fn merge(&mut self, o: &FlowCounts) {
        self.xoff_received = self.xoff_received.saturating_add(o.xoff_received);
        self.xon_received = self.xon_received.saturating_add(o.xon_received);
        self.xoff_sent = self.xoff_sent.saturating_add(o.xoff_sent);
        self.xon_sent = self.xon_sent.saturating_add(o.xon_sent);
        self.set_xoff = self.set_xoff.saturating_add(o.set_xoff);
        self.set_xon = self.set_xon.saturating_add(o.set_xon);
    }

    fn any(&self) -> bool {
        *self != FlowCounts::default()
    }
}

impl fmt::Display for FlowCounts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} XOFF and {} XON received, {} XOFF and {} XON sent",
            self.xoff_received, self.xon_received, self.xoff_sent, self.xon_sent
        )?;
        if self.set_xoff > 0 || self.set_xon > 0 {
            write!(f, ", {} SETXOFF and {} SETXON", self.set_xoff, self.set_xon)?;
        }
        Ok(())
    }
}

/// A request that pends (an overlapped handle's read, write or
/// WaitCommEvent): it is completed by whoever sees it end (the
/// interrupt's `serial` thread, a purge, a cancel, the close).
struct Pending {
    op: Op,
    /// The port's count of requests when it came (`Port::issued`).
    id: u32,
    /// The tick its timeouts count from: when it became the port's
    /// current read or write (requests of a kind are served in order).
    start: Option<u64>,
    request: Request,
}

enum Op {
    /// `data` holds what was taken so far (room for `want` reserved).
    Read {
        data: Vec<u8>,
        want: usize,
        last: Option<u64>,
        generation: u32,
        timeouts: Timeouts,
    },
    /// `total`: its total timeout (ms from when it became current).
    Write {
        data: Vec<u8>,
        sent: usize,
        generation: u32,
        total: Option<u64>,
    },
    Wait {
        generation: u32,
    },
}

impl Op {
    fn name(&self) -> &'static str {
        match self {
            Op::Read { .. } => "read",
            Op::Write { .. } => "write",
            Op::Wait { .. } => "WaitCommEvent",
        }
    }
}

/// What a finished request hands back.
enum Outcome {
    /// A read's bytes (copied to its buffer at completion).
    Bytes(Vec<u8>),
    /// A write's bytes sent.
    Count(usize),
    /// WaitCommEvent's events.
    Mask(u32),
}

/// A request that ended under the ports' lock, completed once it is let
/// go (`Done::complete`: the buffer, IO_STATUS_BLOCK, event, completion
/// port and completion routine, through `notify::complete`).
struct Finished {
    id: u32,
    what: &'static str,
    status: NtStatus,
    outcome: Outcome,
    request: Request,
}

/// The requests a pass over a port ended (at most PENDING).
struct Done {
    list: [Option<Finished>; PENDING],
    port: Text,
    index: usize,
}

impl Done {
    fn new(index: usize, port: Text) -> Done {
        Done { list: [const { None }; PENDING], port, index }
    }

    fn push(&mut self, f: Finished) {
        if let Some(slot) = self.list.iter_mut().find(|s| s.is_none()) {
            *slot = Some(f);
        }
    }

    /// The status of request `id`, if it ended here.
    fn status_of(&self, id: u32) -> Option<NtStatus> {
        self.list.iter().flatten().find(|f| f.id == id).map(|f| f.status)
    }

    /// Completes them (with the ports' lock let go: the program's memory
    /// is written); a cancelled one is logged. A port whose adapter was
    /// found gone is let go first (`let_go_if_lost`).
    fn complete(self) {
        if self.list.iter().any(Option::is_some) {
            let_go_if_lost(self.index);
        }
        for f in self.list.into_iter().flatten() {
            let pid = f.request.process.id;
            let bytes = match &f.outcome {
                Outcome::Bytes(b) => b.len(),
                Outcome::Count(n) => *n,
                Outcome::Mask(_) => 4,
            };
            event(
                "completed",
                self.port.as_str(),
                pid,
                format_args!(r#","op":"{}","status":"{:#x}","bytes":{bytes}"#, f.what, f.status.0),
            );
            if f.status == NtStatus::CANCELLED {
                let moved = match f.outcome {
                    Outcome::Bytes(_) => "bytes it had taken are handed back with it",
                    Outcome::Count(_) => "bytes had been sent",
                    Outcome::Mask(_) => "events",
                };
                log!(
                    info,
                    "serial: {}: a pending {} of pid {pid} cancelled ({} {moved})",
                    self.port,
                    f.what,
                    if matches!(f.outcome, Outcome::Mask(_)) { 0 } else { bytes }
                );
            }
            if f.status.0 >= 0xc000_0000 {
                // A read or write that a cancel, a purge, an error or the
                // device's going ended partway still reports what it
                // moved (IRP_MJ_READ and IRP_MJ_WRITE (Serial): the
                // Information member is the bytes transferred, whatever
                // the status): a read's bytes go to its buffer, and what
                // it had not taken stays in the queue for the next read.
                match f.outcome {
                    Outcome::Bytes(data) => {
                        let n = data.len() as u64;
                        super::notify::complete_moved(f.request, f.status, &data, n);
                    }
                    Outcome::Count(n) => {
                        super::notify::complete_moved(f.request, f.status, &[], n as u64);
                    }
                    Outcome::Mask(_) => super::notify::complete_count(f.request, f.status, 0),
                }
                continue;
            }
            match f.outcome {
                Outcome::Bytes(data) => super::notify::complete(f.request, f.status, &data),
                Outcome::Count(n) => super::notify::complete_count(f.request, f.status, n as u64),
                Outcome::Mask(m) => super::notify::complete(f.request, f.status, &m.to_le_bytes()),
            }
        }
    }
}

/// The settings a program sets, as logged last (`Port::logged`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Settings {
    baud: u32,
    line: LineControl,
    flow: HandFlow,
}

/// What carries a port's bytes (`transport`).
enum Link {
    Uart(transport::Uart),
    Usb(transport::Usb),
}

/// A short name (`COM3`, `\Device\USBSER000`) kept without allocating.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Text {
    buf: [u8; 24],
    len: u8,
}

impl Text {
    fn of(args: fmt::Arguments) -> Text {
        let mut note = Note { buf: [0; 160], len: 0 };
        let _ = fmt::write(&mut note, args);
        let len = note.len.min(24);
        let mut buf = [0; 24];
        buf[..len].copy_from_slice(&note.buf[..len]);
        Text { buf, len: len as u8 }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..usize::from(self.len)]).unwrap_or("?")
    }
}

impl fmt::Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

struct Port {
    link: Link,
    /// `\Device\Serial1`, `\Device\USBSER000`.
    device: Text,
    /// `COM2`.
    name: Text,
    /// A USB adapter unplugged: its names are gone, its requests fail
    /// (`transport::GONE`); the slot is reused once its handle closes.
    gone: bool,
    /// Its adapter is gone and a thread is removing its names
    /// (`let_go`); `gone` is set once they are.
    leaving: bool,
    /// A USB adapter's device object and DOS name link, let go of when
    /// it is unplugged.
    objects: Option<(ObjectRef, ObjectRef)>,
    /// Its device in the Plug and Play tree (`pnp`), removed with it.
    pnp: Option<pnp::Entry>,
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
    /// This open's interrupts (a UART's).
    irqs: IrqCounts,
    /// What the interrupt handler saw that the `serial` thread has yet
    /// to log (`report_poll`).
    unreported: Polled,
    /// The `serial` thread has something to do for it: something to
    /// report, or pending requests to look at.
    dirty: bool,
    /// Requests that pend, oldest first (room for PENDING reserved when
    /// the port is made: neither the interrupt nor a request allocates
    /// for it).
    pending: Vec<Pending>,
    /// Requests counted for `Pending::id`; this open's that pended and
    /// were cancelled (the close line).
    issued: u32,
    pended: u32,
    cancelled: u32,
    /// A synchronous handle's writes in progress (EV_TXEMPTY waits for
    /// them to end).
    sync_writes: u32,
    /// Software flow control (XON/XOFF, `flow`'s AUTO_TRANSMIT and
    /// AUTO_RECEIVE): sending is paused by an XOFF received (or
    /// SET_XOFF) since tick `paused`, until an XON (or SET_XON).
    paused: Option<u64>,
    /// An XOFF was sent (the far end is held off) and no XON since.
    xoff_sent: bool,
    /// XonChar or XoffChar waiting to be sent, ahead of any write's bytes
    /// and whatever holds them (`send_flow`).
    flow_out: Option<u8>,
    /// This open's XOFF and XON received and sent (the close line).
    flow_counts: FlowCounts,
    /// Its name under the Linux personality's /dev (`ttyS1`, `ttyUSB0`,
    /// `ttyACM0`: `lx::serial`).
    linux: Text,
    /// The Linux descriptor's wait queue while a Linux process has it
    /// open (poll, select, epoll and its reads wait there): woken with
    /// the waiters' events.
    lx_waiters: Option<KArc<crate::unix::Waiters>>,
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
    fn t(&mut self) -> &mut dyn Transport {
        match &mut self.link {
            Link::Uart(u) => u,
            Link::Usb(u) => u,
        }
    }

    fn tr(&self) -> &dyn Transport {
        match &self.link {
            Link::Uart(u) => u,
            Link::Usb(u) => u,
        }
    }

    /// STATUS_INVALID_DEVICE_STATE once the device is gone.
    fn present(&self) -> Result<(), NtStatus> {
        if self.gone || self.tr().gone() { Err(GONE) } else { Ok(()) }
    }

    fn settings(&self) -> Settings {
        Settings { baud: self.baud, line: self.line, flow: self.flow }
    }

    /// Sets the line (rate, line control, break) through the transport.
    fn program_line(&mut self) -> Result<(), NtStatus> {
        let (baud, line, brk) = (self.baud, self.line, self.brk);
        self.t().program(baud, line, brk)
    }

    fn set_mcr(&mut self, mcr: u8) -> Result<(), NtStatus> {
        self.t().set_mcr(mcr)?;
        self.mcr = mcr;
        Ok(())
    }

    fn set_line_bit(&mut self, bit: u8, on: bool) -> Result<(), NtStatus> {
        let mcr = if on { self.mcr | bit } else { self.mcr & !bit };
        if mcr != self.mcr {
            self.set_mcr(mcr)?;
        }
        Ok(())
    }

    /// DTR and RTS as the handshake settings say (a handshake line starts
    /// on: there is room).
    fn apply_flow_lines(&mut self) -> Result<(), NtStatus> {
        let dtr = self.flow.control & DTR_MASK != 0;
        let rts = matches!(self.flow.replace & RTS_MASK, RTS_CONTROL | RTS_HANDSHAKE);
        self.set_line_bit(uart::MCR_DTR, dtr)?;
        self.set_line_bit(uart::MCR_RTS, rts)
    }

    /// Why the transmitter waits (SERIAL_TX_WAITING_*): an output
    /// handshake whose line is off, an XOFF received (or SET_XOFF), an
    /// XOFF sent while the settings say to stop sending after it (no
    /// SERIAL_XOFF_CONTINUE: the DCB's fTXContinueOnXoff FALSE).
    fn hold(&self) -> u32 {
        let mut hold = 0;
        if self.paused.is_some() {
            hold |= HOLD_XON;
        }
        if self.xoff_sent
            && self.flow.replace & AUTO_RECEIVE != 0
            && self.flow.replace & XOFF_CONTINUE == 0
        {
            hold |= HOLD_XOFF_SENT;
        }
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
        if let Some(w) = &self.lx_waiters {
            w.wake_all();
        }
    }

    /// Reads the modem status: the events its changes make, and whether
    /// anything changed.
    fn read_lines(&mut self) -> (u32, bool) {
        let Ok(msr) = self.t().modem() else { return (0, false) };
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

    /// What a USB adapter received, into the queue, its readers woken; what
    /// there is to report is the `serial` thread's.
    fn take_received(&mut self) {
        // A fast adapter has more than one poll takes. Again only while
        // the queue has room: what the adapter still holds is not lost,
        // what a full queue gets is.
        for _ in 0..POLL_ROUNDS {
            let polled = self.poll();
            self.unreported.merge(&polled);
            if (polled.received as usize) < POLL_BYTES || self.rx.free() < POLL_BYTES {
                break;
            }
        }
    }

    /// One poll: what came, the line errors and the modem lines. Returns
    /// what to report once the lock is let go.
    fn poll(&mut self) -> Polled {
        let mut p = Polled::default();
        let mut events = 0;
        let mut came = [(0u8, 0u8, false); POLL_BYTES];
        let mut n = 0;
        let received = self.t().receive(POLL_BYTES, &mut |byte, errors| {
            if let Some(slot) = came.get_mut(n) {
                *slot = (byte.unwrap_or(0), errors, byte.is_some());
                n += 1;
            }
        });
        if received.is_err() {
            p.gone = true;
            self.wake_all();
            return p;
        }
        for &(mut byte, errors, is_byte) in &came[..n] {
            if errors != 0 {
                p.lsr |= errors;
                for (count, (bit, _)) in p.errors.iter_mut().zip(ERROR_KINDS) {
                    if errors & bit != 0 {
                        *count += 1;
                    }
                }
                self.note_lsr(errors);
                events |= if errors & uart::LSR_BREAK != 0 { EV_BREAK } else { 0 };
                events |= if errors & !uart::LSR_BREAK != 0 { EV_ERR } else { 0 };
            }
            if !is_byte {
                continue;
            }
            // Output flow control: XoffChar pauses sending, XonChar
            // resumes it; neither is data (as termios' IXON, which
            // documents VSTOP and VSTART as "not passed as input").
            if self.flow.replace & AUTO_TRANSMIT != 0
                && errors & (uart::LSR_BREAK | uart::LSR_PARITY | uart::LSR_FRAMING) == 0
                && (byte == self.chars.xoff() || byte == self.chars.xon())
            {
                let now = platform::ticks();
                let mut one = FlowCounts::default();
                if byte == self.chars.xoff() {
                    one.xoff_received = 1;
                    self.paused.get_or_insert(now);
                } else {
                    one.xon_received = 1;
                    if let Some(at) = self.paused.take() {
                        p.resumed_after = Some(now.saturating_sub(at));
                        self.dirty |= !self.pending.is_empty();
                    }
                }
                p.flow.merge(&one);
                self.flow_counts.merge(&one);
                continue;
            }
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
        events |= self.tx_empty_event();
        if p.received > 0 && self.rx.len() * 5 >= self.rx.capacity() * 4 {
            events |= EV_RX80FULL;
        }
        let (line_events, lines_changed) = self.read_lines();
        events |= line_events;
        p.lines_changed = lines_changed;
        self.receive_flow();
        let new = self.raise(events);
        if p.received > 0 || new || p.lsr != 0 || lines_changed || p.queue_full > 0 || p.flow.any()
        {
            self.wake_all();
        }
        p
    }

    /// Receive handshake: the line drops when fewer than XoffLimit bytes
    /// of room are left, and comes back once no more than XonLimit are
    /// queued (after every receive, and after every read takes bytes:
    /// nothing else would raise it again, as a peer held off sends
    /// nothing to interrupt for).
    fn receive_flow(&mut self) {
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
            // A transport that cannot set it now is gone (`p.gone` at the
            // next poll).
            if free < i64::from(self.flow.xoff_limit) {
                let _ = self.set_line_bit(bit, false);
            } else if queued <= i64::from(self.flow.xon_limit) {
                let _ = self.set_line_bit(bit, true);
            }
        }
        // XON/XOFF on input (AUTO_RECEIVE, the DCB's fInX): XoffChar
        // once fewer than XoffLimit bytes of room are left, XonChar once
        // no more than XonLimit are queued; XonChar too if input flow
        // control was turned off with the far end still held off.
        if self.flow.replace & AUTO_RECEIVE != 0 {
            if !self.xoff_sent && free < i64::from(self.flow.xoff_limit) {
                self.xoff_sent = true;
                self.flow_out = Some(self.chars.xoff());
            } else if self.xoff_sent && queued <= i64::from(self.flow.xon_limit) {
                self.xoff_sent = false;
                self.flow_out = Some(self.chars.xon());
            }
        } else if self.xoff_sent {
            self.xoff_sent = false;
            self.flow_out = Some(self.chars.xon());
        }
        self.send_flow();
    }

    /// Sends the XON or XOFF waiting (`flow_out`) if the transmitter has
    /// room: ahead of any write's bytes, and whatever holds those (an
    /// XON must go out even while this end is itself paused).
    fn send_flow(&mut self) {
        let Some(c) = self.flow_out else { return };
        if self.present().is_err() {
            return;
        }
        let room = self.t().room().unwrap_or(0);
        if room == 0 || self.t().send(&[c]).unwrap_or(0) == 0 {
            // Sent at the next look: the transmitter's interrupt or the
            // adapter's next poll.
            return;
        }
        self.flow_out = None;
        self.tx_busy = true;
        let xoff = c == self.chars.xoff();
        let sent = FlowCounts {
            xoff_sent: u32::from(xoff),
            xon_sent: u32::from(!xoff),
            ..FlowCounts::default()
        };
        self.flow_counts.merge(&sent);
        self.unreported.flow.merge(&sent);
        self.dirty = true;
    }

    /// Pauses sending (`on`: SET_XOFF) or resumes it (SET_XON), as an
    /// XOFF or XON received would.
    fn set_paused(&mut self, on: bool) {
        let now = platform::ticks();
        let mut note = FlowCounts::default();
        if on {
            note.set_xoff = 1;
            self.paused.get_or_insert(now);
        } else {
            note.set_xon = 1;
            if let Some(at) = self.paused.take() {
                self.unreported.resumed_after = Some(now.saturating_sub(at));
            }
        }
        self.flow_counts.merge(&note);
        self.unreported.flow.merge(&note);
        self.dirty = true;
        self.wake_all();
    }

    /// Keeps the events of the mask that came; whether one is new (its
    /// waiters are then woken, and a pending WaitCommEvent looked at).
    fn raise(&mut self, events: u32) -> bool {
        let new = events & self.mask & !self.history;
        self.history |= events & self.mask;
        if new != 0 {
            self.wake_all();
            if self.pending.iter().any(|p| matches!(p.op, Op::Wait { .. })) {
                self.dirty = true;
            }
        }
        new != 0
    }

    /// EV_TXEMPTY if what was sent has left the transmitter's buffer and
    /// no write is under way (a write's next bytes are not its end).
    fn tx_empty_event(&mut self) -> u32 {
        let writing =
            self.sync_writes > 0 || self.pending.iter().any(|p| matches!(p.op, Op::Write { .. }));
        if self.tx_busy && !writing && self.t().tx_empty().unwrap_or(false) {
            self.tx_busy = false;
            return EV_TXEMPTY;
        }
        0
    }

    /// The modem lines read now (a request's look at them): their
    /// changes are events and are reported as the interrupt's are.
    fn lines_now(&mut self) {
        let (events, changed) = self.read_lines();
        if changed {
            self.unreported.lines_changed = true;
            self.dirty = true;
            self.wake_all();
        }
        self.raise(events);
    }

    /// A UART's interrupt: each cause IIR names is served (a poll reads
    /// the line status, the data and the modem lines, which clears them;
    /// reading IIR clears an empty transmit FIFO's), until none is left.
    /// Whether the `serial` thread has something to do.
    fn interrupt(&mut self) -> bool {
        self.irqs.total = self.irqs.total.wrapping_add(1);
        let open = self.owner.is_some() && !self.gone;
        let mut rounds = 0;
        loop {
            let Link::Uart(u) = &self.link else { return false };
            let Some(cause) = u.cause() else {
                if rounds == 0 {
                    self.irqs.none = self.irqs.none.wrapping_add(1);
                }
                break;
            };
            let count = match cause {
                transport::Cause::Line => &mut self.irqs.line,
                transport::Cause::Received => &mut self.irqs.received,
                transport::Cause::Transmit => &mut self.irqs.transmit,
                transport::Cause::Modem => &mut self.irqs.modem,
            };
            *count = count.wrapping_add(1);
            if !open {
                // A closed port's interrupts are off: one already on its
                // way. Off again; nothing is kept.
                self.t().interrupts(false);
                return false;
            }
            if cause == transport::Cause::Transmit {
                // Room in the FIFO: a write waiting for it goes on.
                self.wake_all();
            }
            let polled = self.poll();
            self.unreported.merge(&polled);
            rounds += 1;
            if rounds == IRQ_ROUNDS {
                if let Link::Uart(u) = &self.link {
                    u.retrigger();
                }
                self.irqs.retriggered = self.irqs.retriggered.wrapping_add(1);
                break;
            }
        }
        self.feed_writes();
        if self.unreported.any() || !self.pending.is_empty() {
            self.dirty = true;
        }
        self.dirty
    }

    /// Hands the oldest pending write what the transmitter takes now
    /// (none while an output handshake holds it). Its end is the
    /// `serial` thread's to report (`dirty`).
    fn feed_writes(&mut self) {
        if self.present().is_err() {
            return;
        }
        let Some(i) = self.pending.iter().position(|p| matches!(p.op, Op::Write { .. })) else {
            return;
        };
        self.send_flow();
        if self.hold() != 0 || self.flow_out.is_some() {
            return;
        }
        loop {
            let room = match self.t().room() {
                Ok(n) if n > 0 => n,
                _ => return,
            };
            let mut chunk = [0u8; 256];
            let n = {
                let Op::Write { data, sent, .. } = &self.pending[i].op else { return };
                let n = (data.len() - *sent).min(room).min(chunk.len());
                chunk[..n].copy_from_slice(&data[*sent..*sent + n]);
                n
            };
            if n == 0 {
                return;
            }
            let took = match self.t().send(&chunk[..n]) {
                Ok(t) => t,
                Err(_) => return,
            };
            if took > 0 {
                self.tx_busy = true;
                self.stats.sent = self.stats.sent.wrapping_add(took as u32);
            }
            if let Op::Write { data, sent, .. } = &mut self.pending[i].op {
                *sent += took;
                if *sent == data.len() {
                    self.dirty = true;
                    return;
                }
            }
            if took < n {
                return;
            }
        }
    }

    /// Looks at every pending request at tick `now`: the ones that ended
    /// (their data, their timeouts, a purge, SetCommMask, the device
    /// gone) go into `done`. Reads are served in order, as are writes:
    /// the oldest of each kind is the current one, and its timeouts
    /// count from when it became so. The next tick a timeout is due, if
    /// any.
    fn service_pending(&mut self, now: u64, done: &mut Done) -> Option<u64> {
        self.feed_writes();
        let gone = self.present().err();
        let abort = self.flow.control & ERROR_ABORT != 0 && self.errors != 0;
        let (mut read_turn, mut write_turn) = (true, true);
        let mut next: Option<u64> = None;
        let mut i = 0;
        while i < self.pending.len() {
            let ended = self.step(i, now, gone, abort, &mut read_turn, &mut write_turn, &mut next);
            match ended {
                Some((status, outcome)) => {
                    let p = self.pending.remove(i);
                    if matches!(p.op, Op::Wait { .. }) {
                        self.event_waiting = false;
                    }
                    if status == NtStatus::CANCELLED {
                        self.cancelled = self.cancelled.wrapping_add(1);
                    }
                    done.push(Finished {
                        id: p.id,
                        what: p.op.name(),
                        status,
                        outcome,
                        request: p.request,
                    });
                }
                None => i += 1,
            }
        }
        let events = self.tx_empty_event();
        self.raise(events);
        next
    }

    /// One pending request's look (`service_pending`): Some when it ends.
    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        i: usize,
        now: u64,
        gone: Option<NtStatus>,
        abort: bool,
        read_turn: &mut bool,
        write_turn: &mut bool,
        next: &mut Option<u64>,
    ) -> Option<(NtStatus, Outcome)> {
        let (rx_gen, tx_gen, wait_gen) = (self.rx_gen, self.tx_gen, self.wait_gen);
        let mut due = |at: u64| *next = Some(next.map_or(at, |n: u64| n.min(at)));
        match &mut self.pending[i].op {
            Op::Read { data, generation, .. } => {
                if let Some(e) = gone {
                    return Some((e, Outcome::Bytes(core::mem::take(data))));
                }
                if *generation != rx_gen || abort {
                    return Some((NtStatus::CANCELLED, Outcome::Bytes(core::mem::take(data))));
                }
                if !core::mem::replace(read_turn, false) {
                    return None;
                }
            }
            Op::Write { data, sent, generation, total } => {
                if let Some(e) = gone {
                    return Some((e, Outcome::Count(*sent)));
                }
                if *generation != tx_gen || abort {
                    return Some((NtStatus::CANCELLED, Outcome::Count(*sent)));
                }
                if *sent == data.len() {
                    return Some((NtStatus::SUCCESS, Outcome::Count(*sent)));
                }
                if !core::mem::replace(write_turn, false) {
                    return None;
                }
                let (sent, total) = (*sent, *total);
                let start = *self.pending[i].start.get_or_insert(now);
                if let Some(ms) = total {
                    let deadline = start + ms_to_ticks(ms);
                    if now >= deadline {
                        return Some((NtStatus::TIMEOUT, Outcome::Count(sent)));
                    }
                    due(deadline);
                }
                return None;
            }
            Op::Wait { generation } => {
                if let Some(e) = gone {
                    return Some((e, Outcome::Mask(0)));
                }
                if *generation != wait_gen {
                    return Some((NtStatus::SUCCESS, Outcome::Mask(0)));
                }
                if self.history != 0 {
                    return Some((
                        NtStatus::SUCCESS,
                        Outcome::Mask(core::mem::take(&mut self.history)),
                    ));
                }
                return None;
            }
        }
        // The current read: what is queued, under its timeouts.
        let start = *self.pending[i].start.get_or_insert(now);
        let mut chunk = [0u8; 256];
        loop {
            let Op::Read { data, want, .. } = &self.pending[i].op else { return None };
            let room = (*want - data.len()).min(chunk.len());
            if room == 0 {
                break;
            }
            let n = self.rx.take(&mut chunk[..room]);
            if n == 0 {
                break;
            }
            if let Op::Read { data, last, .. } = &mut self.pending[i].op {
                // Room for `want` was reserved when it was issued.
                let _ = data.try_extend_from_slice(&chunk[..n]);
                *last = Some(ticks_to_ms(now.saturating_sub(start)));
            }
            self.receive_flow();
        }
        let Op::Read { data, want, last, timeouts, .. } = &mut self.pending[i].op else {
            return None;
        };
        let elapsed = ticks_to_ms(now.saturating_sub(start));
        match timeouts.read_step(*want as u64, data.len() as u64, elapsed, *last) {
            Step::Done(status) => Some((status, Outcome::Bytes(core::mem::take(data)))),
            Step::Wait(until) => {
                if let Some(ms) = until {
                    due(start + ms_to_ticks(ms));
                }
                None
            }
        }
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
#[derive(Default, Clone, Copy)]
struct Polled {
    received: u32,
    queue_full: u32,
    /// LSR error bits seen.
    lsr: u8,
    /// How many of each: overrun, parity, framing, break.
    errors: [u32; 4],
    lines_changed: bool,
    /// The transport's device is gone (a USB adapter unplugged).
    gone: bool,
    /// XON/XOFF received and sent, SET_XOFF and SET_XON (software flow
    /// control), and how long the last pause that ended lasted (ticks).
    flow: FlowCounts,
    resumed_after: Option<u64>,
}

/// The LSR bits of `Polled::errors`, and their names.
const ERROR_KINDS: [(u8, &str); 4] = [
    (uart::LSR_OVERRUN, "overrun"),
    (uart::LSR_PARITY, "parity"),
    (uart::LSR_FRAMING, "framing"),
    (uart::LSR_BREAK, "break"),
];

impl Polled {
    fn merge(&mut self, o: &Polled) {
        self.received = self.received.saturating_add(o.received);
        self.queue_full = self.queue_full.saturating_add(o.queue_full);
        self.lsr |= o.lsr;
        for (a, b) in self.errors.iter_mut().zip(o.errors) {
            *a = a.saturating_add(b);
        }
        self.lines_changed |= o.lines_changed;
        self.gone |= o.gone;
        self.flow.merge(&o.flow);
        if o.resumed_after.is_some() {
            self.resumed_after = o.resumed_after;
        }
    }

    /// Whether it has something to log.
    fn any(&self) -> bool {
        self.lsr != 0 || self.queue_full > 0 || self.lines_changed || self.gone || self.flow.any()
    }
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
            (s.flow.replace & AUTO_TRANSMIT != 0, " XON/XOFF-out"),
            (s.flow.replace & AUTO_RECEIVE != 0, " XON/XOFF-in"),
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

/// The most ports at once (`ObjectBody::SerialDevice` numbers them in a
/// byte): the legacy ones and the USB adapters plugged in.
const MAX_PORTS: usize = 32;
/// The first COM number a USB adapter gets: COM1 and COM2 are left to a
/// PC's own ports, as Windows' ports class commonly leaves them.
const USB_FIRST_COM: u32 = 3;

/// A port in its first state: 9600 8N1, no handshake (DTR and RTS on
/// while open), the default queue and characters, no timeouts.
fn new_port(link: Link, device: Text, name: Text, linux: Text) -> Result<Port, NtStatus> {
    Ok(Port {
        link,
        device,
        name,
        linux,
        lx_waiters: None,
        gone: false,
        leaving: false,
        objects: None,
        pnp: None,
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
        irqs: IrqCounts::default(),
        unreported: Polled::default(),
        dirty: false,
        pending: {
            let mut v = Vec::new();
            v.try_reserve_exact(PENDING).map_err(|_| NtStatus::NO_MEMORY)?;
            v
        },
        issued: 0,
        pended: 0,
        cancelled: 0,
        sync_writes: 0,
        paused: None,
        xoff_sent: false,
        flow_out: None,
        flow_counts: FlowCounts::default(),
    })
}

/// Finds the machine's serial ports and names each (`\Device\Serial<n>`,
/// `\??\COM<n+1>`, a SERIALCOMM value) and the USB serial adapters
/// plugged in (`follow_usb`); starts the poll thread if there is a port
/// or adapters may come. Called after the registry is up.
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
    let usb = platform::usb_serial_offered();
    if found == 0 && !usb {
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
    let seen = if usb { follow_usb(u32::MAX) } else { 0 };
    if let Err(e) = platform::spawn("serial", poll_thread, seen as usize) {
        log!(warn, "serial: no poll thread ({e:?}): the ports open but nothing is received");
    }
}

/// Wakes the poll thread: a USB serial adapter came or went (`usb`'s
/// thread calls this after bumping `usb_serial_generation`).
pub fn kick() {
    if let Some(kick) = KICK.lock().as_ref() {
        wait::set_signal(kick, 1);
    }
}

/// Names port `hw` and puts its UART in a known state: 9600 8N1, FIFOs
/// on, interrupts off, DTR and RTS off until it is opened.
fn publish(hw: usize, base: u16, name: &'static str, irq: u8) -> Result<(), NtStatus> {
    let unit =
        com_number(name).and_then(|n| n.checked_sub(1)).ok_or(NtStatus::INVALID_PARAMETER)?;
    // Its interrupt, masked until an open turns it on (the platform logs
    // why it cannot be routed).
    let Some(routed) = platform::uart_route(hw, on_interrupt) else {
        return Err(NtStatus::DEVICE_NOT_READY);
    };
    let mut uart = transport::Uart::new(hw, base, irq, routed);
    uart.init(BAUD_DEFAULT, LineControl::DEFAULT)?;
    let device = Text::of(format_args!("\\Device\\Serial{unit}"));
    let linux = Text::of(format_args!("ttyS{unit}"));
    let port = new_port(Link::Uart(uart), device, Text::of(format_args!("{name}")), linux)?;
    let index = {
        let mut ports = PORTS.lock();
        ports.try_reserve(1).map_err(|_| NtStatus::NO_MEMORY)?;
        let index = ports.len();
        ports.try_push(port).map_err(|_| NtStatus::NO_MEMORY)?;
        index
    };
    name_port(index, device, Text::of(format_args!("{name}")), pnp::Kind::Uart { com: unit + 1 })?;
    log!(
        info,
        "serial: \\Device\\Serial{unit} ({name}): a 16550 at I/O {base:#x}, IRQ {irq} (GSI {}, vector {:#x}, {}; on while open); /dev/{linux} under Linux",
        routed.gsi,
        routed.vector,
        if routed.level { "level" } else { "edge" }
    );
    Ok(())
}

/// Names port `index`: its device object, the DOS name linked to it and
/// its SERIALCOMM value. The objects, for a port that may go.
fn name_port(
    index: usize,
    device: Text,
    name: Text,
    kind: pnp::Kind,
) -> Result<(ObjectRef, ObjectRef), NtStatus> {
    let object = KObject::with_permanence(ObjectBody::SerialDevice(index as u8), true)
        .map_err(|_| NtStatus::NO_MEMORY)?;
    let device_name = wide(format_args!("{device}"))?;
    super::namespace::create(None, &device_name, object.clone(), false, false)?;
    let link = super::namespace::new_symbolic_link(&device_name)?;
    let link_name = wide(format_args!("\\??\\{name}"))?;
    if let Err(e) = super::namespace::create(None, &link_name, link.clone(), false, false) {
        super::namespace::unlink(&object);
        return Err(e);
    }
    if let Err(e) = list_in_serialcomm(&device_name, name.as_str()) {
        super::namespace::unlink(&link);
        super::namespace::unlink(&object);
        return Err(e);
    }
    list_in_pnp(index, pnp::Entry { kind, port_name: name });
    Ok((object, link))
}

/// Puts port `index` in the Plug and Play tree (`pnp`), where SetupAPI
/// lists it. A port that cannot be put there still opens by its name:
/// only the listing lacks it, which the warning says.
fn list_in_pnp(index: usize, entry: pnp::Entry) {
    let now = platform::system_time();
    match pnp::add(&entry, now) {
        Ok(()) => {
            log!(
                info,
                "serial: {}: in the Plug and Play tree as {}, \"{}\" (Ports class, COMPORT interface)",
                entry.port_name,
                entry.instance_id(),
                entry.friendly_name()
            );
            if let Some(p) = PORTS.lock().get_mut(index) {
                p.pnp = Some(entry);
            }
        }
        Err(e) => {
            log!(
                warn,
                "serial: {}: not put in the Plug and Play tree as {} ({e:?}): SetupAPI does not list it",
                entry.port_name,
                entry.instance_id()
            );
            let _ = pnp::remove(&entry, now);
        }
    }
}

/// Follows the USB serial adapters if they changed since generation
/// `seen` (u32::MAX: at boot): names each new one as a port and lets the
/// ports of those gone go. The generation now.
fn follow_usb(seen: u32) -> u32 {
    let now = platform::usb_serial_generation();
    if now == seen {
        return now;
    }
    let blank = crate::usb::serial::Info {
        id: 0,
        port: 0,
        model: crate::usb::serial::Model::Acm,
        vendor: 0,
        product: 0,
    };
    let mut list = [blank; 16];
    let n = platform::usb_serial_ports(&mut list);
    let list = &list[..n.min(list.len())];
    // The ports of adapters no longer listed.
    let count = PORTS.lock().len();
    for index in 0..count {
        let gone = {
            let ports = PORTS.lock();
            ports.get(index).is_some_and(|p| {
                !p.gone && matches!(&p.link, Link::Usb(u) if !list.iter().any(|i| i.id == u.id))
            })
        };
        if gone {
            let_go(index);
        }
    }
    for info in list {
        let known = PORTS
            .lock()
            .iter()
            .any(|p| !p.gone && matches!(&p.link, Link::Usb(u) if u.id == info.id));
        if !known && let Err(e) = publish_usb(info) {
            log!(
                warn,
                "serial: the {} on USB port {} ({:04x}:{:04x}) not named ({e:?}): no program can open it",
                info.model.name(),
                info.port,
                info.vendor,
                info.product
            );
        }
    }
    now
}

/// Names a USB serial adapter: `\Device\USBSER<nnn>` (the lowest number
/// free) and `COM<n>` (the lowest free from COM3), a SERIALCOMM value;
/// its line set to the port's first settings, DTR and RTS off.
fn publish_usb(info: &crate::usb::serial::Info) -> Result<(), NtStatus> {
    // Its control transfers with no port's lock held (only this thread
    // names ports).
    let mut usb = transport::Usb::new(info);
    usb.program(BAUD_DEFAULT, LineControl::DEFAULT, false)?;
    usb.set_mcr(0)?;
    let (index, device, name, linux) = {
        let mut ports = PORTS.lock();
        let in_use = |f: &dyn Fn(&Port) -> bool| ports.iter().any(|p| !p.gone && f(p));
        let com = (USB_FIRST_COM..)
            .find(|&n| !in_use(&|p: &Port| com_number(p.name.as_str()) == Some(n)))
            .unwrap_or(USB_FIRST_COM);
        let unit = (0u32..)
            .find(|&n| {
                let text = Text::of(format_args!("\\Device\\USBSER{n:03}"));
                !in_use(&|p: &Port| p.device == text)
            })
            .unwrap_or(0);
        let device = Text::of(format_args!("\\Device\\USBSER{unit:03}"));
        let name = Text::of(format_args!("COM{com}"));
        // Linux's name: an FTDI is a usb-serial port, `ttyUSB<n>`; a
        // CDC-ACM function `ttyACM<n>`; each the lowest number free.
        let prefix = match info.model {
            crate::usb::serial::Model::Acm => "ttyACM",
            _ => "ttyUSB",
        };
        let n = (0u32..)
            .find(|&n| {
                let text = Text::of(format_args!("{prefix}{n}"));
                !in_use(&|p: &Port| p.linux == text)
            })
            .unwrap_or(0);
        let linux = Text::of(format_args!("{prefix}{n}"));
        let port = new_port(Link::Usb(usb), device, name, linux)?;
        // A slot whose adapter is gone and whose handle is closed is
        // taken again.
        let index = match ports.iter().position(|p| p.gone && p.owner.is_none()) {
            Some(i) => {
                ports[i] = port;
                i
            }
            None if ports.len() < MAX_PORTS => {
                ports.try_reserve(1).map_err(|_| NtStatus::NO_MEMORY)?;
                ports.try_push(port).map_err(|_| NtStatus::NO_MEMORY)?;
                ports.len() - 1
            }
            None => return Err(NtStatus::INSUFFICIENT_RESOURCES),
        };
        (index, device, name, linux)
    };
    let kind = pnp::Kind::Usb {
        model: info.model,
        vendor: info.vendor,
        product: info.product,
        usb_port: info.port,
    };
    match name_port(index, device, name, kind) {
        Ok(objects) => {
            if let Some(p) = PORTS.lock().get_mut(index) {
                p.objects = Some(objects);
            }
        }
        Err(e) => {
            if let Some(p) = PORTS.lock().get_mut(index) {
                p.gone = true;
            }
            return Err(e);
        }
    }
    log!(
        info,
        "serial: {device} ({name}): {} on USB port {} ({:04x}:{:04x}, device {}); /dev/{linux} under Linux",
        info.model.name(),
        info.port,
        info.vendor,
        info.product,
        info.id
    );
    event(
        "attached",
        name.as_str(),
        0,
        format_args!(
            r#","device":"{}","kind":"{}","usb_port":{},"id":{},"linux":"{linux}""#,
            JsonPath(device.as_str()),
            info.model.name(),
            info.port,
            info.id
        ),
    );
    Ok(())
}

/// A device path with its backslashes escaped for an event's JSON.
struct JsonPath<'a>(&'a str);

impl fmt::Display for JsonPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for part in self.0.split_inclusive('\\') {
            match part.strip_suffix('\\') {
                Some(head) => write!(f, "{head}\\\\")?,
                None => f.write_str(part)?,
            }
        }
        Ok(())
    }
}

/// Lets port `index` go if its adapter was found gone (a transfer or
/// request answered `Failure::Gone`) and it is not yet: what every
/// request runs before it returns and every completion before it is
/// delivered, so that whatever tells a program its adapter is gone comes
/// after its names are (`let_go`).
fn let_go_if_lost(index: usize) {
    let lost = PORTS.lock().get(index).is_some_and(|p| !p.gone && p.tr().gone());
    if lost {
        let_go(index);
    }
}

/// Lets go of port `index`, whose USB adapter is gone. **Invariant: the
/// names go before anything says the adapter is gone**, as on Windows,
/// where a program that sees a device removed no longer finds it in
/// SERIALCOMM or SetupAPI: the port is claimed (`leaving`), its
/// SERIALCOMM value removed, its Plug and Play entry, then its device
/// object and DOS name; only then is it marked gone, its waiters woken
/// and its requests failed. Every path that can see the adapter gone
/// first (a request, the `serial` thread's poll, a completion: they go
/// through `let_go_if_lost`) comes here, and one that finds another
/// thread letting it go waits until it is done. Each step is logged.
/// The requests in it end and its handle's fail from then on
/// (`transport::GONE`); the slot is taken again once the handle is
/// closed.
fn let_go(index: usize) {
    let claim = {
        let mut ports = PORTS.lock();
        let Some(p) = ports.get_mut(index) else { return };
        if p.gone {
            return;
        }
        if p.leaving {
            None
        } else {
            p.leaving = true;
            Some((p.device, p.name, p.owner, p.objects.take(), p.pnp.take()))
        }
    };
    let Some((device, name, owner, objects, entry)) = claim else {
        wait_until_gone(index);
        return;
    };
    log!(info, "serial: {name}: its adapter is gone: its names go first, then its requests fail");
    // `failpoint=serial_gone:delay:<ms>`: the window between the claim
    // and the names' removal widened (scenario usb_serial_slow_gone).
    let _ = crate::failpoint::hit(crate::failpoint::Point::SerialGone);
    let delay = crate::failpoint::delay_ms(crate::failpoint::Point::SerialGone);
    if delay > 0 {
        log!(info, "serial: {name}: letting go held {delay} ms (failpoint serial_gone)");
        platform::sleep_ms(delay);
    }
    match unlist_in_serialcomm(device.as_str()) {
        Ok(()) => {
            log!(info, "serial: {name}: {device} removed from SERIALCOMM");
        }
        Err(e) => {
            log!(warn, "serial: {name}: its SERIALCOMM value not removed ({e:?})");
        }
    }
    if let Some(entry) = entry {
        match pnp::remove(&entry, platform::system_time()) {
            Ok(()) => {
                log!(
                    info,
                    "serial: {name}: {} removed from the Plug and Play tree",
                    entry.instance_id()
                );
            }
            Err(e) => {
                log!(
                    warn,
                    "serial: {name}: {} not wholly removed from the Plug and Play tree ({e:?}): SetupAPI may still list it",
                    entry.instance_id()
                );
            }
        }
    }
    if let Some((object, link)) = objects {
        super::namespace::unlink(&link);
        super::namespace::unlink(&object);
        log!(info, "serial: {name}: {device} and \\??\\{name} unlinked");
    }
    if let Some(p) = PORTS.lock().get_mut(index) {
        p.gone = true;
        p.leaving = false;
        if let Link::Usb(u) = &mut p.link {
            u.set_gone();
        }
        p.wake_all();
    }
    match owner {
        Some(pid) => {
            log!(
                info,
                "serial: {name}: the device is gone ({device} and {name} removed; pid {pid} has it open: its requests fail from now on)"
            );
        }
        None => {
            log!(info, "serial: {name}: the device is gone ({device} and {name} removed)");
        }
    }
    event(
        "gone",
        name.as_str(),
        owner.unwrap_or(0),
        format_args!(r#","device":"{}""#, JsonPath(device.as_str())),
    );
}

/// Waits until another thread's `let_go` of port `index` is done (woken
/// by its `wake_all`).
fn wait_until_gone(index: usize) {
    let waiter = match Waiter::new(index) {
        Ok(w) => w,
        Err(e) => {
            log!(
                warn,
                "serial: port {index}: not waited for while it is let go ({e:?}): this request may end before its names are gone"
            );
            return;
        }
    };
    loop {
        {
            let ports = PORTS.lock();
            match ports.get(index) {
                Some(p) if !p.gone => waiter.arm(),
                _ => return,
            }
        }
        if waiter.wait(None).is_err() {
            return;
        }
    }
}

/// Removes port `device`'s value from SERIALCOMM.
fn unlist_in_serialcomm(device: &str) -> Result<(), NtStatus> {
    use super::registry;
    let key = wide(format_args!("\\Registry\\Machine\\HARDWARE\\DEVICEMAP\\SERIALCOMM"))?;
    let value = wide(format_args!("{device}"))?;
    let now = platform::system_time();
    registry::with(|r| {
        let at = r.lookup(registry::ROOT, registry::Registry::absolute(&key)?)?;
        r.delete_value(at, &value, now)
    })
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
    /// Opened for synchronous I/O (FILE_SYNCHRONOUS_IO_*: CreateFile
    /// without FILE_FLAG_OVERLAPPED): every request completes in its
    /// call. Otherwise a request that cannot complete at once pends.
    pub synchronous: bool,
    /// Its completion port and key (CreateIoCompletionPort).
    pub completion: IrqMutex<Option<(ObjectRef, u64)>>,
    /// FILE_IO_COMPLETION_NOTIFICATION_INFORMATION's flags
    /// (SetFileCompletionNotificationModes): 1 skips the port's packet
    /// for a request done in its call, 2 leaves the handle's own signal.
    pub modes: core::sync::atomic::AtomicU32,
    pub dispatcher: KArc<Dispatcher>,
    /// Opened by the Linux personality (`lx::serial`): its writes have
    /// no timeouts, its reads are the line discipline's (`take`).
    pub linux: bool,
}

/// Who opens a port: an NT handle (synchronous or overlapped), or a
/// Linux descriptor (`lx::serial`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Opener {
    Nt { synchronous: bool },
    Linux,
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
pub fn open(index: usize, pid: u64, opener: Opener) -> Result<ObjectRef, NtStatus> {
    let note = {
        let mut ports = PORTS.lock();
        let port = ports.get_mut(index).ok_or(NtStatus::NO_SUCH_DEVICE)?;
        if let Some(owner) = port.owner {
            let name = port.name;
            drop(ports);
            log!(info, "serial: {name}: open by pid {pid} refused: pid {owner} has it open");
            event("refused", name.as_str(), pid, format_args!(r#","owner":{owner}"#));
            return Err(NtStatus::ACCESS_DENIED);
        }
        // Gone between the lookup of its name and now.
        if port.gone {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
        }
        port.program_line()?;
        port.t().reset();
        port.rx.clear();
        port.errors = 0;
        port.logged_errors = 0;
        port.mask = 0;
        port.history = 0;
        port.tx_busy = false;
        port.stats = Stats::default();
        port.reads = 0;
        port.writes = 0;
        port.apply_flow_lines()?;
        let _ = port.read_lines();
        port.irqs = IrqCounts::default();
        port.unreported = Polled::default();
        port.pended = 0;
        port.cancelled = 0;
        port.paused = None;
        port.xoff_sent = false;
        port.flow_out = None;
        port.flow_counts = FlowCounts::default();
        port.owner = Some(pid);
        port.logged = Some(port.settings());
        // A UART's interrupts (its I/O APIC entry, then the UART's own).
        port.t().interrupts(true);
        let over = Text::of(format_args!("{}", port.tr().kind()));
        (
            port.name,
            Describe(port.settings(), port.mcr).to_string_note(),
            port.msr,
            over,
            port.linux,
        )
    };
    let (name, settings, msr, over, linux) = note;
    let synchronous = opener != (Opener::Nt { synchronous: false });
    if let Some(kick) = KICK.lock().as_ref() {
        wait::set_signal(kick, 1);
    }
    let file = File {
        port: index,
        synchronous,
        completion: IrqMutex::new(None),
        modes: core::sync::atomic::AtomicU32::new(0),
        dispatcher: KArc::try_new(Dispatcher::new(1)).map_err(|_| NtStatus::NO_MEMORY)?,
        linux: opener == Opener::Linux,
    };
    let object = KObject::new(ObjectBody::SerialFile(file)).map_err(|_| NtStatus::NO_MEMORY)?;
    let mode = match opener {
        Opener::Nt { synchronous: true } => "synchronous",
        Opener::Nt { synchronous: false } => "overlapped",
        Opener::Linux => "linux",
    };
    if opener == Opener::Linux {
        log!(
            info,
            "serial: {name} ({over}) opened by pid {pid} as /dev/{linux} (linux): {settings}, lines {}",
            Lines(msr)
        );
    } else {
        log!(
            info,
            "serial: {name} ({over}) opened by pid {pid} ({mode}): {settings}, lines {}",
            Lines(msr)
        );
    }
    event(
        "open",
        name.as_str(),
        pid,
        format_args!(r#","lines":{msr},"kind":"{over}","mode":"{mode}","linux":"{linux}""#),
    );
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
        port.lx_waiters = None;
        // A device that is gone takes neither (nothing to undo).
        if !port.gone {
            port.t().interrupts(false);
            let _ = port.set_mcr(0);
            if core::mem::take(&mut port.brk) {
                let _ = port.program_line();
            }
        }
        // Its requests still pending end (IRP_MJ_CLEANUP's cancel).
        let mut done = Done::new(index, port.name);
        while !port.pending.is_empty() {
            let p = port.pending.remove(0);
            let outcome = match p.op {
                Op::Read { data, .. } => Outcome::Bytes(data),
                Op::Write { sent, .. } => Outcome::Count(sent),
                Op::Wait { .. } => Outcome::Mask(0),
            };
            port.cancelled = port.cancelled.wrapping_add(1);
            done.push(Finished {
                id: p.id,
                what: "request",
                status: NtStatus::CANCELLED,
                outcome,
                request: p.request,
            });
        }
        port.event_waiting = false;
        let settings = port.take_settings_note().map(|s| Describe(s, 0).to_string_note());
        let counts = (port.reads, port.writes, port.pended, port.cancelled);
        let over = port.tr().interrupt_driven().then_some(port.irqs);
        let flow = port.flow_counts;
        port.paused = None;
        port.xoff_sent = false;
        port.flow_out = None;
        (port.name, pid, port.stats, port.rx.len(), counts, over, settings, done, flow)
    };
    let (name, pid, s, unread, (reads, writes, pended, cancelled), irqs, settings, done, flow) =
        note;
    let_go_if_lost(index);
    done.complete();
    if let Some(settings) = settings {
        log!(info, "serial: {name}: {settings} (set by pid {pid})");
    }
    log!(
        info,
        "serial: {name} closed by pid {pid}: {} bytes received in {reads} reads ({unread} unread), {} sent in {writes} writes ({pended} requests pended, {cancelled} cancelled); errors: {} overrun, {} parity, {} framing, {} breaks, {} bytes lost to a full queue{}{}{}",
        s.received,
        s.sent,
        s.overrun,
        s.parity,
        s.framing,
        s.breaks,
        s.queue_overrun,
        if irqs.is_some() { "; " } else { "" },
        IrqNote(irqs),
        FlowNote(flow)
    );
    let i = irqs.unwrap_or_default();
    event(
        "close",
        name.as_str(),
        pid,
        format_args!(
            r#","received":{},"sent":{},"unread":{unread},"overrun":{},"parity":{},"framing":{},"breaks":{},"queue_overrun":{},"pended":{pended},"cancelled":{cancelled},"interrupts":{},"irq_received":{},"irq_transmit":{},"irq_line":{},"irq_modem":{},"irq_none":{},"xoff_received":{},"xon_received":{},"xoff_sent":{},"xon_sent":{}"#,
            s.received,
            s.sent,
            s.overrun,
            s.parity,
            s.framing,
            s.breaks,
            s.queue_overrun,
            i.total,
            i.received,
            i.transmit,
            i.line,
            i.modem,
            i.none,
            flow.xoff_received,
            flow.xon_received,
            flow.xoff_sent,
            flow.xon_sent
        ),
    );
}

/// "; XON/XOFF: ..." for an open that had any, or nothing.
struct FlowNote(FlowCounts);

impl fmt::Display for FlowNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.any() { write!(f, "; XON/XOFF: {}", self.0) } else { Ok(()) }
    }
}

/// A UART's interrupt counts, or nothing (a polled transport).
struct IrqNote(Option<IrqCounts>);

impl fmt::Display for IrqNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(i) => write!(f, "{i}"),
            None => Ok(()),
        }
    }
}

/// The interrupt of UART `hw` (`platform::uart_route`'s handler), in
/// interrupt context on the CPU it is routed to: its causes served into
/// the port (`Port::interrupt`), the `serial` thread woken when it has
/// something to log or pending requests to look at.
fn on_interrupt(hw: usize) {
    let wake = {
        let mut ports = PORTS.lock();
        let port = ports.iter_mut().find(|p| matches!(&p.link, Link::Uart(u) if u.hw == hw));
        port.is_some_and(Port::interrupt)
    };
    if wake {
        kick();
    }
}

/// Bytes came from a USB adapter (the platform's thread that hears of it
/// calls this, with no lock held): into the ports' queues at once, so that
/// a reader wakes without the `serial` thread's turn before its own. That
/// thread is woken when a request pends, which it completes, or an adapter
/// is gone; the rest it finds at its next look.
pub fn arrived() {
    let wake = {
        let mut ports = PORTS.lock();
        let mut wake = false;
        for port in ports.iter_mut() {
            if port.owner.is_none() || port.gone || port.tr().interrupt_driven() {
                continue;
            }
            port.take_received();
            wake |= port.unreported.gone || !port.pending.is_empty();
        }
        wake
    };
    if wake {
        kick();
    }
}

/// The `serial` thread: names the USB adapters that come and lets go of
/// those that leave; looks at each open USB adapter's port every
/// millisecond for what nothing says (ROADMAP "Known issues"; the bytes
/// that come are in its queue by then: `arrived`); logs what the UARTs'
/// interrupts saw; completes the pending requests that ended, waking at
/// the next one's timeout. Asleep on KICK otherwise: an open, an adapter
/// coming or going, an interrupt with something for it (`Port::dirty`),
/// a request that pended.
fn poll_thread(seen: usize) {
    let Some(kick) = KICK.lock().clone() else { return };
    let mut seen = seen as u32;
    loop {
        // lint(event-reset): cleared before the look at the ports: what
        // was there before the kick is seen by this look, and what comes
        // during it signals KICK again and ends the wait below at once.
        wait::set_signal(&kick, 0);
        // USB adapters that came or went.
        seen = follow_usb(seen);
        let mut polling = false;
        let mut next: Option<u64> = None;
        let count = PORTS.lock().len();
        for index in 0..count {
            let (report, done) = {
                let mut ports = PORTS.lock();
                let Some(port) = ports.get_mut(index) else { continue };
                let Some(pid) = port.owner else { continue };
                port.dirty = false;
                if !port.gone && !port.tr().interrupt_driven() {
                    polling = true;
                    port.take_received();
                }
                let mut done = Done::new(index, port.name);
                if let Some(at) = port.service_pending(platform::ticks(), &mut done) {
                    next = Some(next.map_or(at, |n| n.min(at)));
                }
                let polled = core::mem::take(&mut port.unreported);
                let new_errors = u32::from(polled.lsr) & !port.logged_errors;
                port.logged_errors |= u32::from(polled.lsr);
                let report = Report {
                    name: port.name,
                    pid,
                    polled,
                    new_errors,
                    msr: port.msr,
                    stats: port.stats,
                    paused: port.paused.is_some(),
                    xoff_sent: port.xoff_sent,
                    queued: port.rx.len(),
                    held: port.pending.iter().any(|p| matches!(p.op, Op::Write { .. }))
                        || port.sync_writes > 0,
                };
                (report, done)
            };
            if report.polled.gone {
                // The adapter stopped answering (unplugged, or a transfer
                // of its failed): its port goes now, before `usb`'s
                // thread says so, and before the requests it ended are
                // completed.
                let_go(index);
                done.complete();
                continue;
            }
            done.complete();
            report_poll(report);
        }
        if polling {
            let _ = wait::wait_for_alertable(
                core::slice::from_ref(&kick),
                false,
                Timeout::Tick(platform::ticks() + 1),
                false,
                WaitReason::Executive,
            );
            continue;
        }
        // Nothing to poll: sleep until KICK or the next timeout. Reset
        // under the ports' lock, under which every reason to kick is
        // set (an owner, `dirty`) before the kick; the USB generation is
        // read after the reset, and `usb` bumps it before it signals.
        {
            let ports = PORTS.lock();
            if ports
                .iter()
                .any(|p| p.dirty || (p.owner.is_some() && !p.gone && !p.tr().interrupt_driven()))
            {
                continue;
            }
            // lint(event-reset): cleared under the ports' lock after
            // seeing nothing to do; whatever gives the thread work
            // (an open, `dirty` from an interrupt or a request) is set
            // under that lock before KICK is signaled, so none after
            // this is missed; a USB change bumps the generation before
            // signalling, and it is read below, after this reset.
            wait::set_signal(&kick, 0);
        }
        if platform::usb_serial_generation() != seen {
            continue;
        }
        let _ = wait::wait_for_alertable(
            core::slice::from_ref(&kick),
            false,
            next.map_or(Timeout::Infinite, Timeout::Tick),
            false,
            WaitReason::Executive,
        );
    }
}

/// What the `serial` thread reports of a port after a pass over it.
struct Report {
    name: Text,
    pid: u64,
    polled: Polled,
    /// The kinds of line error first seen this open (LSR bits).
    new_errors: u32,
    msr: u8,
    stats: Stats,
    /// XON/XOFF: sending paused now, the far end held off now, the bytes
    /// queued, a write waiting.
    paused: bool,
    xoff_sent: bool,
    queued: usize,
    held: bool,
}

/// Logs and reports what one poll of a port saw: each kind of line error
/// once per open in the log (every kind an event, with how many), modem
/// line changes, a full queue, XON/XOFF received and sent.
fn report_poll(r: Report) {
    let Report { name, pid, polled, new_errors, msr, stats, .. } = r;
    let name = name.as_str();
    if polled.lsr != 0 {
        for ((bit, kind), count) in ERROR_KINDS.into_iter().zip(polled.errors) {
            if polled.lsr & bit == 0 {
                continue;
            }
            event("error", name, pid, format_args!(r#","kind":"{kind}","count":{count}"#));
            if new_errors & u32::from(bit) != 0 {
                log!(
                    warn,
                    "serial: {name}: a {kind} error (the first this open; {} overruns, {} parity, {} framing, {} breaks so far; each kind is an events=serial event)",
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
    if polled.flow.any() {
        let f = polled.flow;
        let paused_ms = polled.resumed_after.map(ticks_to_ms);
        log!(
            info,
            "serial: {name}: XON/XOFF: {f}; sending {}{}{}; {}, {} bytes queued",
            if r.paused { "paused" } else { "on" },
            if r.paused && r.held { " (a write waits)" } else { "" },
            PausedFor(paused_ms),
            if r.xoff_sent { "the far end held off (XOFF sent)" } else { "the far end free" },
            r.queued
        );
        event(
            "flow",
            name,
            pid,
            format_args!(
                r#","xoff_received":{},"xon_received":{},"xoff_sent":{},"xon_sent":{},"set_xoff":{},"set_xon":{},"paused":{},"held_off":{},"paused_ms":{},"queued":{}"#,
                f.xoff_received,
                f.xon_received,
                f.xoff_sent,
                f.xon_sent,
                f.set_xoff,
                f.set_xon,
                r.paused,
                r.xoff_sent,
                paused_ms.unwrap_or(0),
                r.queued
            ),
        );
    }
}

/// ", the last pause N ms" for a pause that ended, or nothing.
struct PausedFor(Option<u64>);

impl fmt::Display for PausedFor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(ms) => write!(f, " (it was paused for {ms} ms)"),
            None => Ok(()),
        }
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
            name.as_str(),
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
    let r = read_port(file, want, deliver);
    let_go_if_lost(file.port);
    r
}

fn read_port(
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
            } else if let Err(e) = port.present() {
                (0, Step::Done(e))
            } else {
                waiter.arm();
                let room = (want - got).min(chunk.len());
                let n = port.rx.take(&mut chunk[..room]);
                let now = ticks_to_ms(platform::ticks() - start);
                if n > 0 {
                    last = Some(now);
                    port.receive_flow();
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

/// The port Linux programs name `/dev/<name>` (`ttyS1`, `ttyUSB0`,
/// `ttyACM0`), if it is there (`lx::serial`).
pub fn linux_port(name: &[u8]) -> Option<usize> {
    PORTS.lock().iter().position(|p| !p.gone && p.linux.as_str().as_bytes() == name)
}

/// Port `index`'s names: Linux's (`ttyS1`) and Windows' (`COM2`), and its
/// transport's kind (`16550`, `FTDI`, `CDC-ACM`).
pub fn names(index: usize) -> Option<(Text, Text, &'static str)> {
    PORTS.lock().get(index).map(|p| (p.linux, p.name, p.tr().kind()))
}

/// Takes what came, up to `buf.len()` bytes, without waiting (a Linux
/// descriptor's line discipline reads this way: `lx::serial`).
/// STATUS_INVALID_DEVICE_STATE once the adapter is gone.
pub fn take(file: &File, buf: &mut [u8]) -> Result<usize, NtStatus> {
    let r = take_now(file, buf);
    let_go_if_lost(file.port);
    r
}

fn take_now(file: &File, buf: &mut [u8]) -> Result<usize, NtStatus> {
    let mut ports = PORTS.lock();
    let port = ports.get_mut(file.port).ok_or(NtStatus::NO_SUCH_DEVICE)?;
    port.present()?;
    let n = port.rx.take(buf);
    if n > 0 {
        port.reads = port.reads.wrapping_add(1);
        port.receive_flow();
    }
    Ok(n)
}

/// Bytes received and not yet taken.
pub fn queued(file: &File) -> usize {
    PORTS.lock().get(file.port).map_or(0, |p| p.rx.len())
}

/// Bytes received during this open (grows with every arrival: epoll's
/// edge-triggered count).
pub fn received(file: &File) -> u32 {
    PORTS.lock().get(file.port).map_or(0, |p| p.stats.received)
}

/// Whether the port's adapter is gone (its requests fail).
pub fn gone(file: &File) -> bool {
    PORTS.lock().get(file.port).is_none_or(|p| p.gone)
}

/// Puts a Linux descriptor's wait queue on the port: woken at every
/// change its waiters' events are (bytes in, lines, room to send, gone).
pub fn watch(file: &File, waiters: KArc<crate::unix::Waiters>) {
    if let Some(p) = PORTS.lock().get_mut(file.port) {
        p.lx_waiters = Some(waiters);
    }
}

/// termios' flow control (`lx::serial`): CRTSCTS, IXON and IXOFF with
/// VSTART and VSTOP.
#[derive(Clone, Copy, Debug)]
pub struct LinuxFlow {
    pub rtscts: bool,
    pub ixon: bool,
    pub ixoff: bool,
    pub start: u8,
    pub stop: u8,
}

/// termios' flow control as the port's handflow (`lx::serial`): DTR on
/// while open, RTS on (or, with CRTSCTS, RTS and CTS a handshake), no
/// DSR or DCD handshake, IXON as AUTO_TRANSMIT and IXOFF as AUTO_RECEIVE
/// (sending on after an XOFF sent, as Linux does) with VSTART and VSTOP
/// as XonChar and XoffChar, no character replaced (the line discipline
/// does what termios asks of the bytes). STATUS_INVALID_PARAMETER for
/// VSTART equal to VSTOP (the rest is set).
pub fn set_linux_flow(file: &File, flow: LinuxFlow) -> Result<(), NtStatus> {
    let now = control(file, IOCTL_SERIAL_GET_HANDFLOW, &[], 16)?;
    let b = now.bytes();
    let (mut control_bits, mut replace) = (u32_at(b, 0), u32_at(b, 4));
    control_bits &= !(DTR_MASK | CTS_HANDSHAKE | DSR_HANDSHAKE | DCD_HANDSHAKE | DSR_SENSITIVITY);
    control_bits &= !ERROR_ABORT;
    control_bits |= DTR_CONTROL | if flow.rtscts { CTS_HANDSHAKE } else { 0 };
    replace &= !(RTS_MASK
        | AUTO_TRANSMIT
        | AUTO_RECEIVE
        | ERROR_CHAR
        | NULL_STRIPPING
        | BREAK_CHAR
        | XOFF_CONTINUE);
    replace |= if flow.rtscts { RTS_HANDSHAKE } else { RTS_CONTROL };
    let chars_ok = flow.start != flow.stop;
    if chars_ok {
        let now = control(file, IOCTL_SERIAL_GET_CHARS, &[], 6)?;
        let mut chars = [0u8; 6];
        chars.copy_from_slice(&now.bytes()[..6]);
        chars[4] = flow.start;
        chars[5] = flow.stop;
        control(file, IOCTL_SERIAL_SET_CHARS, &chars, 0)?;
        if flow.ixon {
            replace |= AUTO_TRANSMIT;
        }
        if flow.ixoff {
            replace |= AUTO_RECEIVE | XOFF_CONTINUE;
        }
    }
    let mut set = [0u8; 16];
    set[..4].copy_from_slice(&control_bits.to_le_bytes());
    set[4..8].copy_from_slice(&replace.to_le_bytes());
    set[8..].copy_from_slice(&b[8..16]);
    control(file, IOCTL_SERIAL_SET_HANDFLOW, &set, 0)?;
    if !chars_ok && (flow.ixon || flow.ixoff) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    Ok(())
}

/// Sends `c` (an XON or XOFF: tcflow's TCION and TCIOFF) at once, ahead
/// of what is being written and whatever holds it.
pub fn send_flow_char(file: &File, c: u8) -> Result<(), NtStatus> {
    let r = send_flow_char_now(file, c);
    let_go_if_lost(file.port);
    r
}

fn send_flow_char_now(file: &File, c: u8) -> Result<(), NtStatus> {
    let mut ports = PORTS.lock();
    let port = ports.get_mut(file.port).ok_or(NtStatus::NO_SUCH_DEVICE)?;
    port.present()?;
    port.flow_out = Some(c);
    port.send_flow();
    port.dirty = true;
    drop(ports);
    kick();
    Ok(())
}

/// Logs and reports what a Linux descriptor asked of port `index` (an
/// ioctl that changed something): a `serial:` line and an
/// `events=serial` event `linux` with the request's name.
pub fn note_linux(index: usize, pid: u64, request: &str, what: fmt::Arguments) {
    let Some((linux, name, _)) = names(index) else { return };
    log!(info, "serial: {name} (/dev/{linux}): {request} by pid {pid}: {what}");
    event(
        "linux",
        name.as_str(),
        pid,
        format_args!(r#","request":"{request}","device":"/dev/{linux}""#),
    );
}

/// Where a write's bytes come from: `fetch(offset, buf)` fills `buf`
/// with the bytes at `offset` of what is written.
pub type Fetch<'a> = dyn FnMut(usize, &mut [u8]) -> Result<(), NtStatus> + 'a;

/// NtWriteFile: `len` bytes, fetched with `fetch(offset, buf)`, into the
/// transmit FIFO as it empties, while no output handshake holds it,
/// under the write timeouts. The status and the bytes written.
pub fn write(file: &File, len: usize, fetch: &mut Fetch<'_>) -> (NtStatus, usize) {
    if let Some(p) = PORTS.lock().get_mut(file.port) {
        p.sync_writes += 1;
    }
    let result = write_synchronous(file, len, fetch);
    let_go_if_lost(file.port);
    // Its end may be the transmitter's (EV_TXEMPTY), which no interrupt
    // reports if the FIFO emptied while the write was still under way.
    if let Some(p) = PORTS.lock().get_mut(file.port) {
        p.sync_writes = p.sync_writes.saturating_sub(1);
        if p.present().is_ok() {
            let events = p.tx_empty_event();
            p.raise(events);
        }
    }
    result
}

fn write_synchronous(file: &File, len: usize, fetch: &mut Fetch<'_>) -> (NtStatus, usize) {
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
            // A Linux descriptor's write has no timeouts (termios has
            // none for output).
            let timeouts = if file.linux { Timeouts::default() } else { p.timeouts };
            (p.tx_gen, timeouts.write_deadline(len as u64).map(|ms| start + ms_to_ticks(ms)))
        }
        None => return (NtStatus::NO_SUCH_DEVICE, 0),
    };
    let mut sent = 0;
    let mut chunk = [0u8; 256];
    // What of `chunk` is fetched, and how much of it the transport took.
    let (mut have, mut off) = (0, 0);
    let step = PORTS.lock().get(file.port).map_or(uart::FIFO, |p| p.tr().chunk());
    loop {
        if off == have {
            have = (len - sent).min(step).min(chunk.len());
            off = 0;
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
            } else if let Err(e) = port.present() {
                Some(e)
            } else {
                waiter.arm();
                port.lines_now();
                // An XON or XOFF waiting goes first, whatever holds the
                // write's bytes.
                port.send_flow();
                let room = if port.hold() == 0 && port.flow_out.is_none() {
                    port.t().room()
                } else {
                    Ok(0)
                };
                match room.and_then(|room| {
                    let end = have.min(off + room);
                    if room == 0 { Ok(0) } else { port.t().send(&chunk[off..end]) }
                }) {
                    Ok(n) => {
                        if n > 0 {
                            port.tx_busy = true;
                            port.stats.sent = port.stats.sent.wrapping_add(n as u32);
                        }
                        off += n;
                        sent += n;
                        None
                    }
                    Err(e) => Some(e),
                }
            }
        };
        if let Some(status) = status {
            return (status, sent);
        }
        if sent == len {
            return (NtStatus::SUCCESS, sent);
        }
        if off == have {
            continue;
        }
        let now = platform::ticks();
        if deadline.is_some_and(|d| now >= d) {
            return (NtStatus::TIMEOUT, sent);
        }
        // A UART's empty FIFO interrupts (and wakes this); a USB
        // adapter's transfer slots free up as fast: look again at the
        // next tick at the latest (sooner if the interrupt, a purge or a
        // line change wakes this).
        let next = now + 1;
        if let Err(e) = waiter.wait(Some(deadline.map_or(next, |d| d.min(next)))) {
            return (e, sent);
        }
    }
}

/// NtFlushBuffersFile: returns once everything written has left the
/// UART (its FIFO and shift register are empty).
pub fn flush(file: &File) -> NtStatus {
    let status = flush_now(file);
    let_go_if_lost(file.port);
    status
}

fn flush_now(file: &File) -> NtStatus {
    let waiter = match Waiter::new(file.port) {
        Ok(w) => w,
        Err(e) => return e,
    };
    loop {
        {
            let mut ports = PORTS.lock();
            let Some(port) = ports.get_mut(file.port) else { return NtStatus::NO_SUCH_DEVICE };
            if let Err(e) = port.present() {
                return e;
            }
            waiter.arm();
            match port.t().idle() {
                Ok(true) => return NtStatus::SUCCESS,
                Ok(false) => {}
                Err(e) => return e,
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
    let_go_if_lost(file.port);
    // The pending requests it ended (a purge's aborts, SetCommMask's end
    // of a WaitCommEvent), completed now; what it saw for the thread.
    settle(file.port);
    // What the request reports, now that the ports' lock is let go.
    for (service, what, detail) in after.ledger.into_iter().flatten() {
        super::ledger::record(service, what, detail);
    }
    if let Some(t) = after.timeouts {
        event(
            "timeouts",
            after.name.as_str(),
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
        event("purge", after.name.as_str(), after.pid, format_args!(r#","flags":{flags}"#));
    }
    let answer = answer?;
    if answer.len > out_len {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    Ok(answer)
}

/// Looks at port `index`'s pending requests now: those that ended are
/// completed; the `serial` thread is woken if requests still pend (for
/// their timeouts) or it has something to report.
fn settle(index: usize) {
    let (done, wake) = {
        let mut ports = PORTS.lock();
        let Some(port) = ports.get_mut(index) else { return };
        if port.pending.is_empty() && !port.dirty {
            return;
        }
        let mut done = Done::new(index, port.name);
        let _ = port.service_pending(platform::ticks(), &mut done);
        let wake = port.dirty || !port.pending.is_empty();
        port.dirty |= wake;
        (done, wake)
    };
    done.complete();
    if wake {
        kick();
    }
}

/// What a pending request starts as (`start`).
pub enum Start {
    /// A read of this many bytes.
    Read(usize),
    /// A write of these bytes.
    Write(Vec<u8>),
    /// WaitCommEvent (WAIT_ON_MASK).
    Wait,
}

/// A request on an overlapped handle (`File::synchronous` false): done
/// at once if it can be (completed here through `request`, as one that
/// completes later is: its buffer, IO_STATUS_BLOCK, event, completion
/// port and routine), else left pending (STATUS_PENDING), completed by
/// whoever sees it end. An error that fails it in its call completes
/// nothing: the caller only returns it.
pub fn start(file: &File, op: Start, request: Request) -> NtStatus {
    let status = start_now(file, op, request);
    let_go_if_lost(file.port);
    status
}

fn start_now(file: &File, op: Start, request: Request) -> NtStatus {
    log_settings(file.port);
    let skip_port = file.modes.load(core::sync::atomic::Ordering::Acquire) & 1 != 0;
    let pid = request.process.id;
    let (done, id, name, what) = {
        let mut ports = PORTS.lock();
        let Some(port) = ports.get_mut(file.port) else { return NtStatus::NO_SUCH_DEVICE };
        if let Err(e) = port.present() {
            return e;
        }
        let op = match op {
            Start::Read(want) => {
                port.reads = port.reads.wrapping_add(1);
                let mut data = Vec::new();
                if data.try_reserve_exact(want).is_err() {
                    return NtStatus::INSUFFICIENT_RESOURCES;
                }
                let timeouts = port.timeouts;
                Op::Read { data, want, last: None, generation: port.rx_gen, timeouts }
            }
            Start::Write(data) => {
                port.writes = port.writes.wrapping_add(1);
                let total = port.timeouts.write_deadline(data.len() as u64);
                Op::Write { data, sent: 0, generation: port.tx_gen, total }
            }
            Start::Wait => {
                if port.mask == 0 || port.event_waiting {
                    return NtStatus::INVALID_PARAMETER;
                }
                port.event_waiting = true;
                Op::Wait { generation: port.wait_gen }
            }
        };
        let what = op.name();
        port.issued = port.issued.wrapping_add(1);
        let id = port.issued;
        let pending = Pending { op, id, start: None, request };
        if port.pending.len() >= PENDING || port.pending.try_push(pending).is_err() {
            if what == "WaitCommEvent" {
                port.event_waiting = false;
            }
            return NtStatus::INSUFFICIENT_RESOURCES;
        }
        let mut done = Done::new(file.port, port.name);
        let _ = port.service_pending(platform::ticks(), &mut done);
        // Done in its call: its packet is skipped with
        // FILE_SKIP_COMPLETION_PORT_ON_SUCCESS.
        for f in done.list.iter_mut().flatten() {
            if f.id == id && skip_port && f.status.0 < 0x8000_0000 {
                f.request.port = None;
            }
        }
        if done.status_of(id).is_none() {
            port.pended = port.pended.wrapping_add(1);
            port.dirty = true;
        }
        (done, id, port.name, what)
    };
    let status = done.status_of(id);
    done.complete();
    match status {
        Some(status) => status,
        None => {
            event("pending", name.as_str(), pid, format_args!(r#","op":"{what}""#));
            kick();
            NtStatus::PENDING
        }
    }
}

/// CancelIo/CancelIoEx: process `pid`'s pending requests on the port
/// (only the one whose IO_STATUS_BLOCK is `iosb`, if given) end with
/// STATUS_CANCELLED. How many.
pub fn cancel(file: &File, pid: u64, iosb: Option<u64>) -> usize {
    let (done, n, name) = {
        let mut ports = PORTS.lock();
        let Some(port) = ports.get_mut(file.port) else { return 0 };
        let mut done = Done::new(file.port, port.name);
        let mut n = 0;
        let mut i = 0;
        while i < port.pending.len() {
            let r = &port.pending[i].request;
            if r.process.id != pid || iosb.is_some_and(|b| b != r.iosb) {
                i += 1;
                continue;
            }
            let p = port.pending.remove(i);
            let outcome = match p.op {
                Op::Read { data, .. } => Outcome::Bytes(data),
                Op::Write { sent, .. } => Outcome::Count(sent),
                Op::Wait { .. } => {
                    port.event_waiting = false;
                    Outcome::Mask(0)
                }
            };
            port.cancelled = port.cancelled.wrapping_add(1);
            n += 1;
            done.push(Finished {
                id: p.id,
                what: match outcome {
                    Outcome::Bytes(_) => "read",
                    Outcome::Count(_) => "write",
                    Outcome::Mask(_) => "WaitCommEvent",
                },
                status: NtStatus::CANCELLED,
                outcome,
                request: p.request,
            });
        }
        (done, n, port.name)
    };
    if n > 0 {
        event("cancel", name.as_str(), pid, format_args!(r#","count":{n}"#));
    }
    done.complete();
    n
}

/// What a request reports once the ports' lock is let go: ledger rows
/// and events.
#[derive(Default)]
struct After {
    name: Text,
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
    port.present()?;
    let answer = match code {
        IOCTL_SERIAL_SET_BAUD_RATE => {
            let baud = u32_at(input(data, 4)?, 0);
            port.tr().check(baud, port.line)?;
            let before = core::mem::replace(&mut port.baud, baud);
            if let Err(e) = port.program_line() {
                port.baud = before;
                return Err(e);
            }
            Answer::none()
        }
        IOCTL_SERIAL_GET_BAUD_RATE => Answer::u32(port.baud),
        IOCTL_SERIAL_SET_LINE_CONTROL => {
            let b = input(data, 3)?;
            let line = LineControl { stop: b[0], parity: b[1], bits: b[2] };
            port.tr().check(port.baud, line)?;
            let before = core::mem::replace(&mut port.line, line);
            if let Err(e) = port.program_line() {
                port.line = before;
                return Err(e);
            }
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
            if flow.replace & RTS_MASK == TRANSMIT_TOGGLE {
                let row =
                    ("serial", "RTS toggled while sending (not done)", u64::from(flow.replace));
                after.ledger[1] = Some(row);
            }
            // Output XON/XOFF turned off: a pause it made ends with it.
            if flow.replace & AUTO_TRANSMIT == 0 && port.flow.replace & AUTO_TRANSMIT != 0 {
                port.paused = None;
                port.wake_all();
            }
            port.flow = flow;
            port.apply_flow_lines()?;
            // Input XON/XOFF as the new limits (or its end) say now.
            port.receive_flow();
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
            port.set_line_bit(uart::MCR_DTR, code == IOCTL_SERIAL_SET_DTR)?;
            Answer::none()
        }
        IOCTL_SERIAL_SET_RTS | IOCTL_SERIAL_CLR_RTS => {
            if matches!(port.flow.replace & RTS_MASK, RTS_HANDSHAKE | TRANSMIT_TOGGLE) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            port.set_line_bit(uart::MCR_RTS, code == IOCTL_SERIAL_SET_RTS)?;
            Answer::none()
        }
        IOCTL_SERIAL_GET_DTRRTS => {
            Answer::u32(u32::from(port.mcr & (uart::MCR_DTR | uart::MCR_RTS)))
        }
        IOCTL_SERIAL_GET_MODEM_CONTROL => Answer::u32(u32::from(port.mcr)),
        IOCTL_SERIAL_SET_MODEM_CONTROL => {
            let mcr = u32_at(input(data, 4)?, 0);
            let settable = port.tr().settable_mcr();
            port.set_mcr(mcr as u8 & settable)?;
            Answer::none()
        }
        IOCTL_SERIAL_SET_FIFO_CONTROL => {
            let fcr = u32_at(input(data, 4)?, 0);
            port.t().fifo_control(fcr as u8)?;
            Answer::none()
        }
        IOCTL_SERIAL_SET_BREAK_ON | IOCTL_SERIAL_SET_BREAK_OFF => {
            port.brk = code == IOCTL_SERIAL_SET_BREAK_ON;
            port.program_line()?;
            Answer::none()
        }
        IOCTL_SERIAL_GET_MODEMSTATUS => {
            port.lines_now();
            Answer::u32(u32::from(port.msr))
        }
        IOCTL_SERIAL_GET_COMMSTATUS => {
            port.lines_now();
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
            let (rx, tx) = (flags & PURGE_RXCLEAR != 0, flags & PURGE_TXCLEAR != 0);
            if rx || tx {
                port.t().purge(rx, tx)?;
            }
            if rx {
                port.rx.clear();
                // Room again: a far end held off is let go (XON, or its
                // handshake line raised).
                port.receive_flow();
            }
            port.wake_all();
            after.purge = Some(flags);
            Answer::none()
        }
        IOCTL_SERIAL_IMMEDIATE_CHAR => {
            let b = input(data, 1)?[0];
            // The FIFO (or every transfer slot) busy, or the output held:
            // Windows queues it ahead of the writes; here it is refused
            // (the program retries).
            if port.hold() != 0 || port.t().room()? == 0 || port.t().send(&[b])? == 0 {
                return Err(NtStatus::DEVICE_BUSY);
            }
            port.tx_busy = true;
            port.stats.sent = port.stats.sent.wrapping_add(1);
            Answer::none()
        }
        // EscapeCommFunction's SETXOFF and SETXON: sending acts as if an
        // XOFF (an XON) had been received.
        IOCTL_SERIAL_SET_XOFF | IOCTL_SERIAL_SET_XON => {
            port.set_paused(code == IOCTL_SERIAL_SET_XOFF);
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
        IOCTL_SERIAL_GET_PROPERTIES => Answer::of(&properties(
            port.rx.capacity() as u32,
            port.tr().data_bits(),
            port.tr().stop_parity(),
        )),
        IOCTL_SERIAL_CONFIG_SIZE => Answer::u32(0),
        _ => {
            after.ledger[0] = Some(("NtDeviceIoControlFile", "serial", u64::from(code)));
            return Err(NtStatus::INVALID_DEVICE_REQUEST);
        }
    };
    Ok(answer)
}

/// SERIAL_COMMPROP (GetCommProperties' COMMPROP): an RS-232 port whose
/// rates are the 16550's (any whose divisor comes within 1%: user
/// rates), 5 to 8 data bits, every parity and stop setting, the
/// handshakes (XON/XOFF included) and both kinds of timeout.
fn properties(rx_queue: u32, data_bits: u16, stop_parity: u16) -> [u8; 64] {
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
        // ProvCapabilities: DTR/DSR, RTS/CTS, CD, parity check,
        // XON/XOFF, total and interval timeouts, special characters.
        (28, 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x40 | 0x80 | 0x100),
        (32, 0x7f), // SettableParams: everything
        (36, BAUDS),
        (44, 0),        // CurrentTxQueue
        (48, rx_queue), // CurrentRxQueue
    ];
    for (at, v) in words {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    b[40..42].copy_from_slice(&data_bits.to_le_bytes()); // SettableData
    b[42..44].copy_from_slice(&stop_parity.to_le_bytes()); // SettableStopParity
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
        port.present()?;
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
            if let Err(e) = port.present() {
                break Err(e);
            }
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
            write!(f, "{} ({}, {}) ", p.name, p.device, Where(p.tr()))?;
            match (p.owner, p.gone) {
                (Some(pid), false) => write!(f, "open by pid {pid}")?,
                (Some(pid), true) => write!(f, "gone, still open by pid {pid}")?,
                (None, true) => f.write_str("gone")?,
                (None, false) => f.write_str("closed")?,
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
            if p.tr().interrupt_driven() {
                write!(f, ", {}", p.irqs)?;
            } else if p.owner.is_some() {
                f.write_str(", polled every millisecond")?;
            }
            if let Some(at) = p.paused {
                let ms = ticks_to_ms(platform::ticks().saturating_sub(at));
                write!(f, ", sending paused by XOFF for {ms} ms")?;
            }
            if p.xoff_sent {
                f.write_str(", the far end held off (XOFF sent)")?;
            }
            if let Some(c) = p.flow_out {
                write!(f, ", {c:#04x} waiting to be sent")?;
            }
            write!(f, ", {} pending", p.pending.len())?;
            for (i, q) in p.pending.iter().enumerate() {
                f.write_str(if i == 0 { " (" } else { ", " })?;
                match &q.op {
                    Op::Read { data, want, .. } => write!(f, "read {}/{}", data.len(), want)?,
                    Op::Write { data, sent, .. } => write!(f, "write {}/{}", sent, data.len())?,
                    Op::Wait { .. } => f.write_str("WaitCommEvent")?,
                }
                write!(f, " of pid {}", q.request.process.id)?;
                if q.start.is_none() {
                    f.write_str(" queued")?;
                }
            }
            if !p.pending.is_empty() {
                f.write_str(")")?;
            }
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
        let p = properties(4096, 0x000f, 0x1f07);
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
        assert_eq!(text, "115200 baud 8N1, DTR on, RTS off, flow CTS XON/XOFF-out");
        assert_eq!(Describe(s, 0).to_string_note().to_string(), Describe(s, 0).to_string());
    }

    #[test]
    fn lines_name_the_modem_status_bits() {
        assert_eq!(Lines(uart::MSR_CTS | uart::MSR_DCD).to_string(), "CTS DCD");
        assert_eq!(Lines(0).to_string(), "none");
    }
}
