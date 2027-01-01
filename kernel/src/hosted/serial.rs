//! The host's serial lines for the program (um's `--serial=<host path>`,
//! once per line): each a terminal device of the host's (`/dev/ttyUSB0`,
//! a pseudo-terminal), in raw mode, which the serial ports' logic
//! (`nt::serial`) gets as a USB serial adapter of the CDC-ACM kind
//! plugged in from the start: COM3, `/dev/ttyACM0` and up, in the order
//! of the options. A line whose other end is closed is an adapter
//! unplugged.
//!
//! Rates are the host's ordinary ones (up to 4 Mbit/s); a break and a
//! line error are not carried.

use crate::nt::platform::SerialPorts;
use crate::nt::serial::uart;
use crate::usb::serial::{Failure, Info, Line, Model, Received};
use alloc::string::String;
use alloc::vec::Vec;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::OnceLock;

static LINES: OnceLock<Vec<File>> = OnceLock::new();

/// Opens the host's lines (before the layer starts).
pub fn configure(paths: &[String]) -> Result<(), String> {
    let mut lines = Vec::new();
    for path in paths {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| alloc::format!("--serial={path}: {e}"))?;
        let mut t = settings(&file)
            .ok_or_else(|| alloc::format!("--serial={path}: not a terminal device"))?;
        // SAFETY: changes the termios it is given.
        unsafe { libc::cfmakeraw(&mut t) };
        t.c_cflag |= libc::CREAD | libc::CLOCAL;
        if !apply(&file, &t) {
            return Err(alloc::format!("--serial={path}: it takes no settings"));
        }
        crate::info!(
            "gala-um: the host's serial line {path} is USB serial adapter {}",
            lines.len()
        );
        super::arrival::watch(file.as_raw_fd(), crate::nt::serial::arrived);
        lines.push(file);
    }
    LINES.set(lines).map_err(|_| String::from("--serial= was set already"))
}

fn settings(file: &File) -> Option<libc::termios> {
    // SAFETY: an all-zero termios is a valid value.
    let mut t: libc::termios = unsafe { core::mem::zeroed() };
    // SAFETY: fills `t`, for a descriptor `file` keeps open.
    (unsafe { libc::tcgetattr(file.as_raw_fd(), &mut t) } == 0).then_some(t)
}

fn apply(file: &File, t: &libc::termios) -> bool {
    // SAFETY: reads `t`, for a descriptor `file` keeps open.
    unsafe { libc::tcsetattr(file.as_raw_fd(), libc::TCSANOW, t) == 0 }
}

fn all() -> &'static [File] {
    LINES.get().map_or(&[], Vec::as_slice)
}

fn line(id: u32) -> Result<&'static File, Failure> {
    all().get(id as usize).ok_or(Failure::Gone)
}

/// What an I/O call says: nothing now, or gone.
fn nothing_or_gone(e: &std::io::Error) -> Result<usize, Failure> {
    match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::Interrupted => Ok(0),
        _ => Err(Failure::Gone),
    }
}

fn speed(baud: u32) -> Option<libc::speed_t> {
    Some(match baud {
        300 => libc::B300,
        600 => libc::B600,
        1200 => libc::B1200,
        2400 => libc::B2400,
        4800 => libc::B4800,
        9600 => libc::B9600,
        19200 => libc::B19200,
        38400 => libc::B38400,
        57600 => libc::B57600,
        115_200 => libc::B115200,
        230_400 => libc::B230400,
        460_800 => libc::B460800,
        921_600 => libc::B921600,
        1_000_000 => libc::B1000000,
        2_000_000 => libc::B2000000,
        3_000_000 => libc::B3000000,
        4_000_000 => libc::B4000000,
        _ => return None,
    })
}

impl SerialPorts for super::Um {
    fn usb_serial_offered() -> bool {
        !all().is_empty()
    }

    fn usb_serial_ports(out: &mut [Info]) -> usize {
        for (n, slot) in out.iter_mut().enumerate().take(all().len()) {
            *slot =
                Info { id: n as u32, port: n as u8 + 1, model: Model::Acm, vendor: 0, product: 0 };
        }
        all().len()
    }

    fn usb_serial_receive(id: u32, out: &mut [u8]) -> Result<Received, Failure> {
        let mut file = line(id)?;
        let len = match file.read(out) {
            Ok(0) if !out.is_empty() => return Err(Failure::Gone),
            Ok(n) => n,
            Err(e) => nothing_or_gone(&e)?,
        };
        let mut bits: libc::c_int = 0;
        // SAFETY: fills `bits`, for a descriptor `file` keeps open.
        let known = unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCMGET, &mut bits) } == 0;
        let lines = [
            (libc::TIOCM_CTS, uart::MSR_CTS),
            (libc::TIOCM_DSR, uart::MSR_DSR),
            (libc::TIOCM_CAR, uart::MSR_DCD),
            (libc::TIOCM_RNG, uart::MSR_RI),
        ];
        // A pseudo-terminal has no modem lines: its far end is there.
        let lines = lines
            .iter()
            .filter(|(host, line)| if known { bits & host != 0 } else { *line != uart::MSR_RI })
            .fold(0, |all, (_, line)| all | line);
        Ok(Received { len, lines, errors: 0, ring: false })
    }

    fn usb_serial_send(id: u32, data: &[u8]) -> Result<usize, Failure> {
        let mut file = line(id)?;
        file.write(data).or_else(|e| nothing_or_gone(&e))
    }

    fn usb_serial_tx_idle(id: u32) -> Result<bool, Failure> {
        let mut waiting: libc::c_int = 0;
        // SAFETY: fills `waiting`, for a descriptor that stays open.
        let r = unsafe { libc::ioctl(line(id)?.as_raw_fd(), libc::TIOCOUTQ, &mut waiting) };
        Ok(r != 0 || waiting == 0)
    }

    fn usb_serial_line(id: u32, l: &Line) -> Result<(), Failure> {
        let file = line(id)?;
        let mut t = settings(file).ok_or(Failure::Gone)?;
        let speed = speed(l.baud).ok_or(Failure::Unsupported)?;
        // SAFETY: both change the termios they are given.
        unsafe {
            libc::cfsetispeed(&mut t, speed);
            libc::cfsetospeed(&mut t, speed);
        }
        t.c_cflag &= !(libc::CSIZE | libc::CSTOPB | libc::PARENB | libc::PARODD | libc::CMSPAR);
        t.c_cflag |= match l.bits {
            5 => libc::CS5,
            6 => libc::CS6,
            7 => libc::CS7,
            _ => libc::CS8,
        };
        t.c_cflag |= if l.stop == 0 { 0 } else { libc::CSTOPB };
        t.c_cflag |= match l.parity {
            0 => 0,
            1 => libc::PARENB | libc::PARODD,
            2 => libc::PARENB,
            3 => libc::PARENB | libc::CMSPAR | libc::PARODD,
            _ => libc::PARENB | libc::CMSPAR,
        };
        if apply(file, &t) { Ok(()) } else { Err(Failure::Refused) }
    }

    fn usb_serial_modem(id: u32, dtr: bool, rts: bool) -> Result<(), Failure> {
        let file = line(id)?;
        for (bit, on) in [(libc::TIOCM_DTR, dtr), (libc::TIOCM_RTS, rts)] {
            let request = if on { libc::TIOCMBIS } else { libc::TIOCMBIC };
            // A pseudo-terminal has none, and says so: nothing to set.
            // SAFETY: reads `bit`, for a descriptor `file` keeps open.
            unsafe { libc::ioctl(file.as_raw_fd(), request, &bit) };
        }
        Ok(())
    }

    fn usb_serial_purge(id: u32, rx: bool, tx: bool) -> Result<(), Failure> {
        let queue = match (rx, tx) {
            (true, true) => libc::TCIOFLUSH,
            (true, false) => libc::TCIFLUSH,
            (false, true) => libc::TCOFLUSH,
            (false, false) => return Ok(()),
        };
        // SAFETY: no memory is passed.
        if unsafe { libc::tcflush(line(id)?.as_raw_fd(), queue) } == 0 {
            Ok(())
        } else {
            Err(Failure::Gone)
        }
    }
}
