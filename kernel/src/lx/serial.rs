//! Serial ports for the Linux personality (ROADMAP SER step 4):
//! `/dev/ttyS<n>` (a PC's UART: ttyS1 is COM2 at 0x2f8), `/dev/ttyUSB<n>`
//! (a USB serial adapter's chip: the FTDI) and `/dev/ttyACM<n>` (a
//! CDC-ACM function), each the same port `nt::serial` drives for Windows
//! programs, with termios over it. Sources: termios(3), tty_ioctl(4),
//! ioctl_tty(2), poll(2) and select(2) (man-pages), POSIX's "General
//! Terminal Interface", stty(1)'s report of a port nothing has set;
//! user/lx/serial_test is the spec (its expected.txt from them: no real
//! Linux has recorded it, lx_expect.rs NOT_RECORDED).
//!
//! - **The port** is opened through `nt::serial::open` as a Linux opener
//!   (`Opener::Linux`): one open at a time across both personalities
//!   (EBUSY for a second, where Linux would allow several: a limit), the
//!   descriptor (`Object::Serial`) holding the NT open until its last
//!   duplicate closes. Its writes have no timeouts; its reads take the
//!   port's input queue without waiting (`nt::serial::take`) into the
//!   line discipline.
//! - **The line discipline** is the pty's (`pty::Ldisc`, host-tested):
//!   received bytes are its typed input (c_iflag, canonical editing,
//!   echo written back to the port), written bytes its output (c_oflag).
//!   Reads honour VMIN and VTIME as termios(3) has them (VMIN 0 and VTIME
//!   0: what is there; VMIN 0, VTIME t: the first byte or t tenths; VMIN
//!   n, VTIME 0: n bytes, or the count asked if fewer; VMIN n, VTIME t: n
//!   bytes, or t tenths after the last byte once one came); O_NONBLOCK
//!   returns what is there or EAGAIN. ISIG's characters raise nothing: a
//!   serial port is never a controlling terminal here.
//! - **termios** is the port's: c_cflag's speed (CBAUD, and TCSETS2's
//!   BOTHER speed as its code), CSIZE, PARENB/PARODD/CMSPAR, CSTOPB are
//!   the port's line (a setting the port cannot make keeps the old one,
//!   which TCGETS then shows, ledgered), CRTSCTS its RTS/CTS handshake,
//!   B0 drops DTR and RTS. It is kept per port from one open to the next
//!   (`SAVED`, by Linux name), as Linux keeps a serial port's.
//! - **The other requests**: TIOCMGET/TIOCMSET/TIOCMBIS/TIOCMBIC (DTR,
//!   RTS; CTS, DSR, CD, RI read), TCFLSH, FIONREAD/TIOCINQ (what the line
//!   discipline has readable), TIOCOUTQ (0: no output queue), TIOCSBRK,
//!   TIOCCBRK, TCSBRK (a break of 250 ms, or with an argument tcdrain),
//!   TCSETSW/TCSETSF's drain, TIOCGWINSZ/TIOCSWINSZ (isatty's),
//!   TIOCEXCL/TIOCNXCL (the port is exclusive anyway). Others are ENOTTY
//!   and a ledger row (`serial ioctl`).
//! - **Readiness**: the port wakes the descriptor's `Waiters` with its
//!   own waiters (`nt::serial::watch`), so poll, select, epoll and
//!   blocking reads wait there.
//!
//! Limits: a write blocks until its bytes are handed to the transport
//! (no output queue, as on the Windows side), whatever O_NONBLOCK says,
//! and a signal does not interrupt it; CLOCAL off neither waits for
//! carrier at open nor hangs up when it drops; HUPCL off still drops DTR
//! and RTS at the close; PARMRK, INPCK and IGNPAR are not applied per
//! byte (line errors are counted by the port); IXANY is not done. Each
//! is a ledger row when asked for. IXON and IXOFF are the port's XON/XOFF
//! flow control with VSTART and VSTOP as its XonChar and XoffChar (the
//! port takes them out of what it receives), tcflow (TCXONC) its
//! SET_XOFF/SET_XON and an XON or XOFF sent at once.
//!
//! Observability: the open is the port's `serial:` line (`opened by pid
//! P as /dev/ttyS1 (linux)`), each termios change, modem line request,
//! flush and break a `serial: COM2 (/dev/ttyS1): <request> by pid P:
//! ...` line and an `events=serial` `linux` event
//! (`nt::serial::note_linux`); the state dump has the descriptor (`lx:
//! pid P fd N: /dev/ttyS1 ...`) and the port (`statedump: serial:`).

use alloc::vec::Vec;

use lx_abi::termios::{self, Termios, Winsize};

use super::dispatch::{Call, Result};
use super::errno::{EAGAIN, EBUSY, EFAULT, EINVAL, EIO, ENOENT, ENOMEM, ENOTTY};
use super::pty::{Ldisc, Typed};
use super::state::{Fd, Object};
use crate::mm::heap::KArc;
use crate::nt::object::{ObjectBody, ObjectRef};
use crate::nt::serial::{self, Opener, Text};
use crate::nt::status::NtStatus;
use crate::nt::{ledger, platform};
use crate::sync::IrqMutex;
use crate::unix::Waiters;

/// The most bytes one read or write moves.
const CHUNK: usize = 64 * 1024;
/// TCSBRK's break, with no argument (Linux sends 0.25 to 0.5 s).
const BREAK_MS: u64 = 250;
/// SERIAL_PURGE_RXCLEAR and TXCLEAR (`nt::serial`).
const PURGE_RXCLEAR: u32 = 8;
const PURGE_TXCLEAR: u32 = 4;
/// GET_DTRRTS's bits, GET_MODEMSTATUS's (a 16550's MSR).
const DTR_STATE: u32 = 1;
const RTS_STATE: u32 = 2;
const MSR_CTS: u32 = 0x10;
const MSR_DSR: u32 = 0x20;
const MSR_RI: u32 = 0x40;
const MSR_DCD: u32 = 0x80;

/// An open port behind a Linux descriptor (`Object::Serial`).
pub struct Tty {
    /// The NT open (`ObjectBody::SerialFile`): the port is open while
    /// this is.
    file: ObjectRef,
    pub index: usize,
    /// `ttyS1`; `COM2`.
    pub linux: Text,
    pub name: Text,
    /// Opened for reading, for writing (O_ACCMODE).
    pub readable: bool,
    pub writable: bool,
    state: IrqMutex<State>,
    pub waiters: KArc<Waiters>,
}

struct State {
    ld: Ldisc,
    /// Bumped as bytes are taken into the line discipline (epoll's
    /// edge-triggered count, with the port's own).
    changes: u64,
    /// When the last byte came (VTIME's interval), monotonic ns.
    last_byte: u64,
}

/// Each port's termios between opens, by Linux name (a port's is kept,
/// as Linux keeps a serial port's).
static SAVED: IrqMutex<[Option<(Text, Termios)>; 32]> =
    IrqMutex::named("lx.serial.saved", [None; 32]);

impl Tty {
    fn file(&self) -> &serial::File {
        match &self.file.body {
            ObjectBody::SerialFile(f) => f,
            // Made from a SerialFile only (`open`).
            _ => unreachable!("lx::serial::Tty holds a serial file"),
        }
    }

    fn termios(&self) -> Termios {
        self.state.lock().ld.t
    }
}

/// The port `/dev/<path>` names, as (major, minor) of its device number
/// (devices(7): ttyS 4:64+n, ttyUSB 188:n, ttyACM 166:n), if there is one.
pub fn device_at(path: &[u8]) -> Option<(u32, u32)> {
    let name = path.strip_prefix(b"/dev/")?;
    serial::linux_port(name)?;
    numbers(name)
}

fn numbers(name: &[u8]) -> Option<(u32, u32)> {
    let number = |digits: &[u8]| -> Option<u32> {
        if digits.is_empty() || digits.len() > 3 {
            return None;
        }
        digits
            .iter()
            .try_fold(0u32, |n, &d| d.is_ascii_digit().then(|| n * 10 + u32::from(d - b'0')))
    };
    if let Some(n) = name.strip_prefix(b"ttyUSB") {
        Some((188, number(n)?))
    } else if let Some(n) = name.strip_prefix(b"ttyACM") {
        Some((166, number(n)?))
    } else if let Some(n) = name.strip_prefix(b"ttyS") {
        Some((4, 64 + number(n)?))
    } else {
        None
    }
}

/// The device number of an open port.
pub fn rdev(tty: &Tty) -> (u32, u32) {
    numbers(tty.linux.as_str().as_bytes()).unwrap_or((4, 64))
}

fn errno_of(status: NtStatus) -> u16 {
    match status {
        NtStatus::ACCESS_DENIED => EBUSY,
        NtStatus::OBJECT_NAME_NOT_FOUND | NtStatus::NO_SUCH_DEVICE => ENOENT,
        NtStatus::NO_MEMORY | NtStatus::INSUFFICIENT_RESOURCES => ENOMEM,
        NtStatus::INVALID_PARAMETER => EINVAL,
        _ => EIO,
    }
}

/// open(2) of `/dev/ttyS1` and the like (`path`).
pub fn open(
    call: &Call<'_>,
    path: &[u8],
    readable: bool,
    writable: bool,
    nonblock: bool,
    cloexec: bool,
) -> Result {
    let name = path.strip_prefix(b"/dev/").ok_or(ENOENT)?;
    let index = serial::linux_port(name).ok_or(ENOENT)?;
    let (linux, com, _) = serial::names(index).ok_or(ENOENT)?;
    let file = serial::open(index, call.process.id, Opener::Linux).map_err(errno_of)?;
    let saved = SAVED.lock().iter().flatten().find(|(n, _)| *n == linux).map(|&(_, t)| t);
    let mut ld = Ldisc::new();
    ld.t = saved.unwrap_or(Termios::fresh_serial());
    let waiters = KArc::try_new(Waiters::default()).map_err(|_| ENOMEM)?;
    let tty = KArc::try_new(Tty {
        file,
        index,
        linux,
        name: com,
        readable,
        writable,
        state: IrqMutex::named("lx.serial", State { ld, changes: 0, last_byte: 0 }),
        waiters: waiters.clone(),
    })
    .map_err(|_| ENOMEM)?;
    serial::watch(tty.file(), waiters);
    // The port as termios says (Linux programs the line at the open).
    let mut t = tty.termios();
    program(&tty, None, &mut t)?;
    tty.state.lock().ld.t = t;
    let f = KArc::try_new(Fd::new(Object::Serial(tty), nonblock)).map_err(|_| ENOMEM)?;
    call.lx.install_from(f, cloexec, 0)
}

/// The descriptor's last duplicate closed: its termios is kept for the
/// port's next open.
pub fn closed(tty: &Tty) {
    let t = tty.termios();
    let mut saved = SAVED.lock();
    if let Some(slot) = saved.iter_mut().find(|s| s.is_some_and(|(n, _)| n == tty.linux)) {
        *slot = Some((tty.linux, t));
    } else if let Some(slot) = saved.iter_mut().find(|s| s.is_none()) {
        *slot = Some((tty.linux, t));
    }
}

/// An IOCTL_SERIAL_* request on the port.
fn ask(tty: &Tty, code: u32, data: &[u8], out: usize) -> core::result::Result<serial::Answer, u16> {
    serial::control(tty.file(), code, data, out)
        .map_err(|e| if e == NtStatus::INVALID_PARAMETER { EINVAL } else { EIO })
}

fn answer_u32(a: &serial::Answer) -> u32 {
    let b = a.bytes();
    if b.len() < 4 { 0 } else { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) }
}

/// Programs the port as `t` says (all of it with `old` None: the open);
/// what the port cannot make is put back in `t` from `old` (or the
/// port's own setting) and ledgered.
fn program(tty: &Tty, old: Option<&Termios>, t: &mut Termios) -> core::result::Result<(), u16> {
    use termios::{CBAUD, CIBAUD, CMSPAR, CRTSCTS, CS5, CS6, CS7, CSIZE, CSTOPB, PARENB, PARODD};
    let line_bits = CBAUD | CIBAUD | CSIZE | CSTOPB | PARENB | PARODD | CMSPAR;
    let wanted = t.cflag;
    let changed = |mask: u32| old.is_none_or(|o| (o.cflag ^ wanted) & mask != 0);
    let baud = termios::speed(t.cflag);
    if baud != 0
        && changed(CBAUD | CIBAUD)
        && let Err(e) = ask(tty, serial::IOCTL_SERIAL_SET_BAUD_RATE, &baud.to_le_bytes(), 0)
    {
        if e == EIO && serial::gone(tty.file()) {
            return Err(EIO);
        }
        // The rate in effect stays, as TCGETS then says.
        ledger::record("serial ioctl", "linux option missing", u64::from(baud));
        let now = ask(tty, serial::IOCTL_SERIAL_GET_BAUD_RATE, &[], 4).map(|a| answer_u32(&a))?;
        let code = termios::code_of(now).unwrap_or(termios::B9600);
        t.cflag = (t.cflag & !(CBAUD | CIBAUD)) | code;
    }
    if changed(CSIZE | CSTOPB | PARENB | PARODD | CMSPAR) {
        let bits = match t.cflag & CSIZE {
            CS5 => 5u8,
            CS6 => 6,
            CS7 => 7,
            _ => 8,
        };
        let parity = match (t.cflag & PARENB != 0, t.cflag & PARODD != 0, t.cflag & CMSPAR != 0) {
            (false, _, _) => 0u8,
            (true, true, false) => 1,
            (true, false, false) => 2,
            (true, true, true) => 3,
            (true, false, true) => 4,
        };
        // CSTOPB at 5 bits is one and a half (as a 16550 makes it).
        let stop = match (t.cflag & CSTOPB != 0, bits) {
            (false, _) => 0u8,
            (true, 5) => 1,
            (true, _) => 2,
        };
        if let Err(e) = ask(tty, serial::IOCTL_SERIAL_SET_LINE_CONTROL, &[stop, parity, bits], 0) {
            if e == EIO && serial::gone(tty.file()) {
                return Err(EIO);
            }
            ledger::record("serial ioctl", "linux option missing", u64::from(t.cflag & line_bits));
            let keep = old.map_or(Termios::fresh_serial().cflag, |o| o.cflag);
            let mask = CSIZE | CSTOPB | PARENB | PARODD | CMSPAR;
            t.cflag = (t.cflag & !mask) | (keep & mask);
        }
    }
    let was_b0 = old.is_some_and(|o| termios::speed(o.cflag) == 0);
    let soft = termios::IXON | termios::IXOFF;
    let soft_changed = old.is_none_or(|o| {
        (o.iflag ^ t.iflag) & soft != 0
            || o.cc[termios::VSTART] != t.cc[termios::VSTART]
            || o.cc[termios::VSTOP] != t.cc[termios::VSTOP]
    });
    if changed(CRTSCTS) || soft_changed || was_b0 {
        let flow = serial::LinuxFlow {
            rtscts: t.cflag & CRTSCTS != 0,
            ixon: t.iflag & termios::IXON != 0,
            ixoff: t.iflag & termios::IXOFF != 0,
            start: t.cc[termios::VSTART],
            stop: t.cc[termios::VSTOP],
        };
        if let Err(e) = serial::set_linux_flow(tty.file(), flow) {
            if serial::gone(tty.file()) {
                return Err(EIO);
            }
            // VSTART equal to VSTOP: the port cannot tell them apart; the
            // ldisc takes them out of the input (not acted on).
            ledger::record("serial termios", "linux option missing", u64::from(e.0));
        }
    }
    // B0: hang up (DTR and RTS off).
    if baud == 0 {
        let _ = ask(tty, serial::IOCTL_SERIAL_CLR_DTR, &[], 0);
        if t.cflag & CRTSCTS == 0 {
            let _ = ask(tty, serial::IOCTL_SERIAL_CLR_RTS, &[], 0);
        }
    }
    // What is kept but not done (the module's limits), when a program
    // asks for it.
    if let Some(o) = old {
        let iflag = (termios::IXANY | termios::PARMRK | termios::INPCK) & t.iflag & !o.iflag;
        if iflag != 0 {
            ledger::record("serial termios", "linux option missing", u64::from(iflag));
        }
        let cflag = (o.cflag & !t.cflag) & (termios::CLOCAL | termios::HUPCL);
        if cflag != 0 {
            ledger::record("serial termios", "linux option missing", u64::from(cflag));
        }
    }
    Ok(())
}

/// What `t` says, for the log: `115200 8N1, raw (VMIN 1, VTIME 0)`.
struct Describe(Termios);

impl core::fmt::Display for Describe {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use termios::{CMSPAR, CRTSCTS, CS5, CS6, CS7, CSIZE, CSTOPB, PARENB, PARODD};
        let t = &self.0;
        let bits = match t.cflag & CSIZE {
            CS5 => 5,
            CS6 => 6,
            CS7 => 7,
            _ => 8,
        };
        let parity = match (t.cflag & PARENB != 0, t.cflag & PARODD != 0, t.cflag & CMSPAR != 0) {
            (false, _, _) => 'N',
            (true, true, false) => 'O',
            (true, false, false) => 'E',
            (true, true, true) => 'M',
            (true, false, true) => 'S',
        };
        let stop = if t.cflag & CSTOPB != 0 { 2 } else { 1 };
        write!(f, "{} {bits}{parity}{stop}", termios::speed(t.cflag))?;
        if t.canonical() {
            write!(f, ", canonical")?;
        } else {
            write!(f, ", raw (VMIN {}, VTIME {})", t.cc[termios::VMIN], t.cc[termios::VTIME])?;
        }
        if t.lflag & termios::ECHO != 0 {
            write!(f, ", echo")?;
        }
        if t.cflag & CRTSCTS != 0 {
            write!(f, ", CRTSCTS")?;
        }
        if t.cflag & termios::CLOCAL == 0 {
            write!(f, ", -clocal")?;
        }
        write!(
            f,
            " (iflag {:#o}, oflag {:#o}, cflag {:#o}, lflag {:#o})",
            t.iflag, t.oflag, t.cflag, t.lflag
        )
    }
}

/// Takes what the port received into the line discipline, writing its
/// echo back to the port. Err(EIO): the port is gone.
fn pump(tty: &Tty) -> core::result::Result<(), u16> {
    let mut echo = Vec::new();
    {
        let mut s = tty.state.lock();
        let mut chunk = [0u8; 256];
        loop {
            let n = serial::take(tty.file(), &mut chunk).map_err(|_| EIO)?;
            if n == 0 {
                break;
            }
            s.changes += 1;
            s.last_byte = platform::monotonic_ns();
            if s.ld.t.cflag & termios::CREAD == 0 {
                continue;
            }
            for &c in &chunk[..n] {
                match s.ld.type_char(c)? {
                    Typed::Nothing => {}
                    // No controlling terminal: nothing to signal.
                    Typed::Signal(_) => {}
                    Typed::FlowControl => {
                        ledger::record(
                            "serial termios",
                            "linux option missing",
                            u64::from(termios::IXON),
                        );
                    }
                }
            }
            if n < chunk.len() {
                break;
            }
        }
        if !s.ld.out.is_empty() {
            echo.try_reserve_exact(s.ld.out.len()).map_err(|_| ENOMEM)?;
            echo.extend(s.ld.out.drain(..));
        }
    }
    if !echo.is_empty() {
        send(tty, &echo)?;
    }
    Ok(())
}

/// Hands `data` to the port (a write's or an echo's processed bytes).
/// The bytes sent.
fn send(tty: &Tty, data: &[u8]) -> core::result::Result<usize, u16> {
    let (status, sent) = serial::write(tty.file(), data.len(), &mut |at, buf: &mut [u8]| {
        buf.copy_from_slice(&data[at..at + buf.len()]);
        Ok(())
    });
    if status.0 >= 0xc000_0000 && sent == 0 {
        return Err(EIO);
    }
    Ok(sent)
}

/// Waits for the port to change (until `deadline`, monotonic ns).
/// Ok(false): the deadline passed.
fn wait(call: &Call<'_>, tty: &Tty, deadline: Option<u64>) -> core::result::Result<bool, u16> {
    let me = platform::current();
    tty.waiters.add(me).map_err(|_| ENOMEM)?;
    super::wait::prepare(call, deadline);
    if serial::queued(tty.file()) > 0 || serial::gone(tty.file()) {
        tty.waiters.remove(me);
        super::wait::abandon();
        return Ok(true);
    }
    let r = super::wait::block(call);
    tty.waiters.remove(me);
    r?;
    Ok(deadline.is_none_or(|d| platform::monotonic_ns() < d))
}

/// read(2).
pub fn read(call: &Call<'_>, f: &Fd, tty: &Tty, buf: u64, count: u64) -> Result {
    let want = (count as usize).min(CHUNK);
    if want == 0 {
        return Ok(0);
    }
    let mut data = Vec::new();
    data.try_reserve_exact(want).map_err(|_| ENOMEM)?;
    data.resize(want, 0);
    let start = platform::monotonic_ns();
    loop {
        if pump(tty).is_err() {
            // Gone: a hung-up terminal reads end of file.
            return Ok(0);
        }
        let (got, deadline) = {
            let mut s = tty.state.lock();
            let t = s.ld.t;
            let (vmin, vtime) = (usize::from(t.cc[termios::VMIN]), u64::from(t.cc[termios::VTIME]));
            let tenths = vtime * 100_000_000;
            let avail = s.ld.readable();
            if t.canonical() {
                (s.ld.take(&mut data), None)
            } else if f.nonblock() {
                (if avail > 0 { s.ld.take(&mut data) } else { None }, None)
            } else if vmin == 0 && vtime == 0 {
                (Some(s.ld.take(&mut data).unwrap_or(0)), None)
            } else if vmin == 0 {
                let d = start + tenths;
                if avail > 0 {
                    (s.ld.take(&mut data), None)
                } else if platform::monotonic_ns() >= d {
                    (Some(0), None)
                } else {
                    (None, Some(d))
                }
            } else if avail >= vmin.min(want) {
                (s.ld.take(&mut data), None)
            } else if vtime > 0 && avail > 0 {
                let d = s.last_byte + tenths;
                if platform::monotonic_ns() >= d {
                    (s.ld.take(&mut data), None)
                } else {
                    (None, Some(d))
                }
            } else {
                (None, None)
            }
        };
        if let Some(n) = got {
            call.process.write(buf, &data[..n]).map_err(|_| EFAULT)?;
            return Ok(n as u64);
        }
        if f.nonblock() {
            return Err(EAGAIN);
        }
        wait(call, tty, deadline)?;
    }
}

/// write(2).
pub fn write(call: &Call<'_>, f: &Fd, tty: &Tty, buf: u64, count: u64) -> Result {
    let n = (count as usize).min(CHUNK);
    let mut data = Vec::new();
    data.try_reserve_exact(n).map_err(|_| ENOMEM)?;
    data.resize(n, 0);
    call.process.read(buf, &mut data).map_err(|_| EFAULT)?;
    let _ = f;
    write_bytes(tty, &data)
}

/// Writes `data` (writev's gathered pieces too): c_oflag's processing,
/// then the port.
pub fn write_bytes(tty: &Tty, data: &[u8]) -> Result {
    if data.is_empty() {
        return Ok(0);
    }
    let out = {
        let mut s = tty.state.lock();
        s.ld.write(data)?;
        let mut out = Vec::new();
        out.try_reserve_exact(s.ld.out.len()).map_err(|_| ENOMEM)?;
        out.extend(s.ld.out.drain(..));
        out
    };
    let sent = send(tty, &out)?;
    Ok(if sent >= out.len() { data.len() } else { sent.min(data.len()) } as u64)
}

/// poll's events.
pub fn readiness(tty: &Tty) -> u16 {
    use super::socket::{POLLHUP, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM};
    if pump(tty).is_err() {
        return POLLHUP | POLLIN | POLLRDNORM;
    }
    let s = tty.state.lock();
    let mut ev = POLLOUT | POLLWRNORM;
    if s.ld.has_input() {
        ev |= POLLIN | POLLRDNORM;
    }
    ev
}

/// A count that grows with each arrival (epoll's EPOLLET).
pub fn changes(tty: &Tty) -> u64 {
    tty.state.lock().changes + u64::from(serial::received(tty.file()))
}

/// The state dump's line for the descriptor.
pub fn describe(pid: u64, fd: usize, tty: &Tty) {
    let s = tty.state.lock();
    crate::info!(
        "lx: pid {pid} fd {fd}: /dev/{} ({}): {}; {} bytes readable, {} in the port's queue, {} waiting",
        tty.linux,
        tty.name,
        Describe(s.ld.t),
        s.ld.readable(),
        serial::queued(tty.file()),
        tty.waiters.len()
    );
}

fn read_u32(call: &Call<'_>, arg: u64) -> core::result::Result<u32, u16> {
    let mut b = [0u8; 4];
    call.process.read(arg, &mut b).map_err(|_| EFAULT)?;
    Ok(u32::from_le_bytes(b))
}

fn write_u32(call: &Call<'_>, arg: u64, v: u32) -> Result {
    call.process.write(arg, &v.to_le_bytes()).map_err(|_| EFAULT)?;
    Ok(0)
}

/// The modem lines as TIOCMGET gives them.
fn modem_lines(tty: &Tty) -> core::result::Result<u32, u16> {
    let out = answer_u32(&ask(tty, serial::IOCTL_SERIAL_GET_DTRRTS, &[], 4)?);
    let msr = answer_u32(&ask(tty, serial::IOCTL_SERIAL_GET_MODEMSTATUS, &[], 4)?);
    let mut m = 0;
    for (have, bit) in [
        (out & DTR_STATE, termios::TIOCM_DTR),
        (out & RTS_STATE, termios::TIOCM_RTS),
        (msr & MSR_CTS, termios::TIOCM_CTS),
        (msr & MSR_DSR, termios::TIOCM_DSR),
        (msr & MSR_RI, termios::TIOCM_RNG),
        (msr & MSR_DCD, termios::TIOCM_CAR),
    ] {
        if have != 0 {
            m |= bit;
        }
    }
    Ok(m)
}

/// Sets DTR and RTS as `want` says (the bits in `which`). A line that
/// is a handshake (RTS with CRTSCTS) is left to the port, ledgered.
fn set_lines(tty: &Tty, want: u32, which: u32) -> core::result::Result<(), u16> {
    for (bit, on, off) in [
        (termios::TIOCM_DTR, serial::IOCTL_SERIAL_SET_DTR, serial::IOCTL_SERIAL_CLR_DTR),
        (termios::TIOCM_RTS, serial::IOCTL_SERIAL_SET_RTS, serial::IOCTL_SERIAL_CLR_RTS),
    ] {
        if which & bit == 0 {
            continue;
        }
        match ask(tty, if want & bit != 0 { on } else { off }, &[], 0) {
            Ok(_) => {}
            Err(EINVAL) => ledger::record("serial ioctl", "linux option missing", u64::from(bit)),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Drains the output (tcdrain).
fn drain(tty: &Tty) -> core::result::Result<(), u16> {
    let status = serial::flush(tty.file());
    if status.0 >= 0xc000_0000 { Err(EIO) } else { Ok(()) }
}

fn flush_input(tty: &Tty) -> core::result::Result<(), u16> {
    ask(tty, serial::IOCTL_SERIAL_PURGE, &PURGE_RXCLEAR.to_le_bytes(), 0)?;
    tty.state.lock().ld.flush_input();
    Ok(())
}

/// ioctl(2).
pub fn ioctl(call: &Call<'_>, tty: &Tty, cmd: u32, arg: u64) -> Result {
    let pid = call.process.id;
    let note = |request: &str, what: core::fmt::Arguments| {
        serial::note_linux(tty.index, pid, request, what)
    };
    if serial::gone(tty.file()) {
        return Err(EIO);
    }
    match cmd {
        termios::TCGETS => {
            let t = tty.termios();
            call.process.write(arg, &super::pty::termios_bytes(&t)).map_err(|_| EFAULT)?;
            Ok(0)
        }
        termios::TCGETS2 => {
            let t = tty.termios();
            call.process.write(arg, &super::pty::termios2_bytes(&t)).map_err(|_| EFAULT)?;
            Ok(0)
        }
        termios::TCSETS
        | termios::TCSETSW
        | termios::TCSETSF
        | termios::TCSETS2
        | termios::TCSETSW2
        | termios::TCSETSF2 => {
            let mut t = super::pty::read_termios(call, cmd, arg)?;
            let request = match cmd {
                termios::TCSETS => "TCSETS",
                termios::TCSETSW => "TCSETSW",
                termios::TCSETSF => "TCSETSF",
                termios::TCSETS2 => "TCSETS2",
                termios::TCSETSW2 => "TCSETSW2",
                _ => "TCSETSF2",
            };
            let flush = matches!(cmd, termios::TCSETSF | termios::TCSETSF2);
            if flush || matches!(cmd, termios::TCSETSW | termios::TCSETSW2) {
                drain(tty)?;
            }
            if flush {
                flush_input(tty)?;
            }
            let old = tty.termios();
            program(tty, Some(&old), &mut t)?;
            tty.state.lock().ld.set(t, false);
            if t != old {
                note(request, format_args!("{}", Describe(t)));
            }
            tty.waiters.wake_all();
            Ok(0)
        }
        termios::TIOCGWINSZ => {
            let w = tty.state.lock().ld.ws;
            let mut b = [0u8; 8];
            for (i, v) in [w.row, w.col, w.xpixel, w.ypixel].iter().enumerate() {
                b[2 * i..2 * i + 2].copy_from_slice(&v.to_le_bytes());
            }
            call.process.write(arg, &b).map_err(|_| EFAULT)?;
            Ok(0)
        }
        termios::TIOCSWINSZ => {
            let mut b = [0u8; 8];
            call.process.read(arg, &mut b).map_err(|_| EFAULT)?;
            let v = |i: usize| u16::from_le_bytes([b[2 * i], b[2 * i + 1]]);
            tty.state.lock().ld.ws = Winsize { row: v(0), col: v(1), xpixel: v(2), ypixel: v(3) };
            Ok(0)
        }
        termios::FIONREAD => {
            pump(tty)?;
            let n = tty.state.lock().ld.readable();
            write_u32(call, arg, n as u32)
        }
        // No output queue: a write returns once its bytes are handed over.
        termios::TIOCOUTQ => write_u32(call, arg, 0),
        termios::TIOCMGET => {
            let m = modem_lines(tty)?;
            write_u32(call, arg, m)
        }
        termios::TIOCMSET | termios::TIOCMBIS | termios::TIOCMBIC => {
            let bits = read_u32(call, arg)?;
            let which = termios::TIOCM_DTR | termios::TIOCM_RTS;
            let (want, which, request) = match cmd {
                termios::TIOCMSET => (bits, which, "TIOCMSET"),
                termios::TIOCMBIS => (bits, bits & which, "TIOCMBIS"),
                _ => (!bits, bits & which, "TIOCMBIC"),
            };
            set_lines(tty, want, which)?;
            let now = modem_lines(tty)?;
            note(
                request,
                format_args!(
                    "{bits:#x}: DTR {}, RTS {}",
                    if now & termios::TIOCM_DTR != 0 { "on" } else { "off" },
                    if now & termios::TIOCM_RTS != 0 { "on" } else { "off" }
                ),
            );
            Ok(0)
        }
        termios::TCFLSH => {
            // TCIFLUSH 0, TCOFLUSH 1, TCIOFLUSH 2.
            if arg > 2 {
                return Err(EINVAL);
            }
            if arg != 1 {
                flush_input(tty)?;
            }
            if arg != 0 {
                ask(tty, serial::IOCTL_SERIAL_PURGE, &PURGE_TXCLEAR.to_le_bytes(), 0)?;
            }
            note(
                "TCFLSH",
                format_args!("{}", ["input", "output", "input and output"][arg as usize]),
            );
            Ok(0)
        }
        termios::TCXONC => {
            // tcflow: TCOOFF 0 and TCOON 1 suspend and restart output,
            // TCIOFF 2 and TCION 3 send VSTOP and VSTART.
            let name = match arg {
                0 => {
                    ask(tty, serial::IOCTL_SERIAL_SET_XOFF, &[], 0)?;
                    "TCOOFF"
                }
                1 => {
                    ask(tty, serial::IOCTL_SERIAL_SET_XON, &[], 0)?;
                    "TCOON"
                }
                2 | 3 => {
                    let t = tty.termios();
                    let c = t.cc[if arg == 2 { termios::VSTOP } else { termios::VSTART }];
                    serial::send_flow_char(tty.file(), c).map_err(errno_of)?;
                    if arg == 2 { "TCIOFF" } else { "TCION" }
                }
                _ => return Err(EINVAL),
            };
            note("TCXONC", format_args!("{name}"));
            Ok(0)
        }
        termios::TIOCSBRK | termios::TIOCCBRK => {
            let on = cmd == termios::TIOCSBRK;
            let code = if on {
                serial::IOCTL_SERIAL_SET_BREAK_ON
            } else {
                serial::IOCTL_SERIAL_SET_BREAK_OFF
            };
            ask(tty, code, &[], 0)?;
            note(
                if on { "TIOCSBRK" } else { "TIOCCBRK" },
                format_args!("break {}", if on { "on" } else { "off" }),
            );
            Ok(0)
        }
        termios::TCSBRK => {
            drain(tty)?;
            if arg == 0 {
                ask(tty, serial::IOCTL_SERIAL_SET_BREAK_ON, &[], 0)?;
                platform::sleep_ms(BREAK_MS);
                ask(tty, serial::IOCTL_SERIAL_SET_BREAK_OFF, &[], 0)?;
                note("TCSBRK", format_args!("a break of {BREAK_MS} ms"));
            }
            Ok(0)
        }
        // The port is one open's at a time already.
        termios::TIOCEXCL | termios::TIOCNXCL => Ok(0),
        // A pty's own requests: not a serial port's (ENOTTY, as Linux).
        termios::TIOCGPTN | termios::TIOCSPTLCK | super::pty::TIOCGPTPEER => Err(ENOTTY),
        _ => {
            ledger::record("serial ioctl", "linux option missing", u64::from(cmd));
            Err(ENOTTY)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_numbers_are_linuxs() {
        assert_eq!(numbers(b"ttyS1"), Some((4, 65)));
        assert_eq!(numbers(b"ttyS0"), Some((4, 64)));
        assert_eq!(numbers(b"ttyUSB0"), Some((188, 0)));
        assert_eq!(numbers(b"ttyUSB12"), Some((188, 12)));
        assert_eq!(numbers(b"ttyACM3"), Some((166, 3)));
        assert_eq!(numbers(b"ttyS"), None);
        assert_eq!(numbers(b"ttyUSBx"), None);
        assert_eq!(numbers(b"tty1"), None);
        // No port is there on the host.
        assert_eq!(device_at(b"/dev/ttyS1"), None);
    }

    #[test]
    fn the_log_says_the_line_and_the_mode() {
        let mut t = Termios::fresh_serial();
        let text = alloc::format!("{}", Describe(t));
        assert!(text.starts_with("9600 8N1, canonical, echo"), "{text}");
        t.make_raw();
        t.cflag = (t.cflag & !(termios::CBAUD | termios::CSIZE))
            | 0o10002
            | termios::CS7
            | termios::PARENB
            | termios::CSTOPB
            | termios::CRTSCTS;
        let text = alloc::format!("{}", Describe(t));
        assert!(text.starts_with("115200 7E2, raw (VMIN 1, VTIME 0), CRTSCTS"), "{text}");
    }
}
