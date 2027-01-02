//! The I/O ports of galavm's machine: what gala's kernel touches on a PC
//! with no devices it must drive (ARCHITECTURE "galavm"). Every port the
//! kernel reads that galavm does not model answers all ones, as an empty
//! ISA bus does, and is logged the first time, with its direction and
//! width, so a kernel that waits on a device galavm lacks says which.
//!
//! - COM1 (0x3f8): the kernel's log, written to galavm's standard output;
//!   the line status always says the transmitter is empty. No input yet.
//!   It is a 16750: a FIFO of 64 bytes for a driver that asks for it, so
//!   that a log line is two exits, not eight.
//! - QEMU's isa-debug-exit (0xf4): a write ends the machine with status
//!   `(value << 1) | 1`, as QEMU does, so scenarios judge it the same way.
//! - QEMU's debug console (0xe9): the event stream, to a file if asked. KVM
//!   hands string output over a byte at a time, so a line may also be
//!   written by its address (`line`).
//! - The boot phase port (0x403, OBSERVABILITY "Early boot"): the
//!   kernel's boot phases, to a file if asked, so the last step reached
//!   is on the host when the machine dies before the serial log says why.
//! - The ACPI PM timer (0x608): 3.579545 MHz from the host's monotonic
//!   clock, 32 bits.
//! - The CMOS clock (0x70, 0x71): the host's UTC time, BCD, 24-hour.
//! - The PS/2 controller (0x60, 0x64), on a machine with a keyboard and
//!   mouse (`input`); its reset line ends the machine.
//! - The pointer (0x404): what it looks like and where it is, for whoever
//!   shows the screen to draw (`pointer`).
//! - PCI configuration mechanism #1 (0xcf8, 0xcfc): the bus's (`pci`), on a
//!   machine that has one; else no devices (all ones).

use std::collections::BTreeSet;
use std::io::Write;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::acpi::PM_TIMER_PORT;
use crate::events::Events;
use crate::input::{self, Input};
use crate::memory::Ram;
use crate::pci::Pci;
use crate::pointer;
use crate::portio;

const COM1: u16 = 0x3f8;
/// The UART's registers past its data (Texas Instruments' TL16C750 data
/// sheet): FIFO control when written, interrupt identification when read.
const FIFO: u16 = COM1 + 2;
const FIFO_ON: u8 = 1 << 0;
const FIFO_64: u8 = 1 << 5;
/// Interrupt identification: none pending, and which FIFO is on.
const NONE_PENDING: u8 = 1;
const FIFOS_ENABLED: u8 = 0b11 << 6;
const LINE_CONTROL: u16 = COM1 + 3;
const DIVISOR_LATCH: u8 = 1 << 7;
const DEBUG_EXIT: u16 = 0xf4;
pub const DEBUGCON: u16 = 0xe9;
/// What a 32-bit read of the debug console gives: it takes a line by its
/// address (the kernel's `arch::debugcon`).
const BY_ADDRESS: u32 = u32::from_le_bytes(*b"gala");
/// Where such a line is held: at a multiple of this, its longest.
const LINE: u64 = 1024;
const PHASES: u16 = 0x403;
const CMOS_INDEX: u16 = 0x70;
const CMOS_DATA: u16 = 0x71;
const PCI_ADDRESS: u16 = 0xcf8;
const PCI_DATA: u16 = 0xcfc;
const PM_TIMER_HZ: u128 = 3_579_545;

/// What a port access asks the machine to do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Continue,
    /// isa-debug-exit: galavm exits with this status.
    Exit(i32),
}

pub struct Ports {
    serial: Box<dyn Write + Send>,
    events: Option<Events>,
    /// Where the last line written by its address was: its address, and that
    /// in the machine's memory.
    line_at: Option<(u64, u64)>,
    phases: Option<Box<dyn Write + Send>>,
    input: Option<Arc<Input>>,
    pointer: Option<pointer::Port>,
    pci: Option<Arc<Pci>>,
    started: Instant,
    cmos_index: u8,
    /// The UART's scratch, line control and FIFO control registers.
    scratch: u8,
    line_control: u8,
    fifo: u8,
    pci_address: u32,
    unknown: BTreeSet<(u16, bool)>,
    /// Log lines galavm itself adds (unmodelled ports), written to the
    /// serial output between the kernel's lines.
    notes: Vec<String>,
}

impl Ports {
    pub fn new(serial: Box<dyn Write + Send>, events: Option<Box<dyn Write + Send>>) -> Ports {
        Ports {
            serial,
            events: events.map(Events::new),
            line_at: None,
            phases: None,
            input: None,
            pointer: None,
            pci: None,
            started: Instant::now(),
            cmos_index: 0,
            scratch: 0,
            line_control: 0,
            fifo: 0,
            pci_address: 0,
            unknown: BTreeSet::new(),
            notes: Vec::new(),
        }
    }

    /// Writes the kernel's boot phases (port 0x403) to `phases`.
    pub fn with_phases(mut self, phases: Box<dyn Write + Send>) -> Ports {
        self.phases = Some(phases);
        self
    }

    /// Gives the machine a keyboard and mouse.
    pub fn with_input(mut self, input: Arc<Input>) -> Ports {
        self.input = Some(input);
        self
    }

    /// Lets the guest leave its pointer to whoever shows the screen.
    pub fn with_pointer(mut self, pointer: pointer::Port) -> Ports {
        self.pointer = Some(pointer);
        self
    }

    /// Gives the machine a PCI bus.
    pub fn with_pci(mut self, pci: Arc<Pci>) -> Ports {
        self.pci = Some(pci);
        self
    }

    /// An event of galavm's own, that happened `at`: `fields` is the JSON
    /// object's inside but for its time.
    pub fn event(&mut self, at: Instant, fields: String) {
        if let Some(e) = self.events.as_mut() {
            e.add(at, fields);
        }
    }

    /// galavm's own lines so far (and clears them).
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    fn note_unknown(&mut self, port: u16, write: bool, width: usize) {
        if self.unknown.insert((port, write)) {
            self.notes.push(format!(
                "galavm: port {port:#x}: {} of {width} byte(s) to a port galavm does not model ({})",
                if write { "a write" } else { "a read" },
                if write { "ignored" } else { "all ones" },
            ));
        }
    }

    /// Whether `port` takes any number of bytes in a row, for which
    /// `write` may then be called once.
    pub fn takes_stream(port: u16) -> bool {
        matches!(port, COM1 | DEBUGCON | PHASES)
    }

    /// A 32-bit `out` to the debug console: a line of the event stream by
    /// its address, whose upper half is all ones, its length less one in the
    /// low 10 bits. It is one place in the kernel's image, looked up in the
    /// page tables at `cr3` the first time.
    pub fn line(
        &mut self,
        value: u32,
        ram: &Ram,
        cr3: impl FnOnce() -> Result<u64, String>,
    ) -> Result<(), String> {
        let at = !u64::from(u32::MAX) | u64::from(value) & !(LINE - 1);
        let len = u64::from(value) % LINE + 1;
        let pa = match self.line_at {
            Some((known, pa)) if known == at => pa,
            _ => portio::physical(ram, cr3()?, at, false)?,
        };
        self.line_at = Some((at, pa));
        let bytes = ram.read(pa, len).ok_or(format!("an event at {pa:#x}, which is not RAM"))?;
        self.write(DEBUGCON, &bytes);
        Ok(())
    }

    /// An `out` of `data` (a string instruction's bytes for `rep outs`).
    pub fn write(&mut self, port: u16, data: &[u8]) -> Action {
        match port {
            COM1 => {
                let _ = self.serial.write_all(data);
                let _ = self.serial.flush();
            }
            // The UART's other registers: some hold a byte; the rest (the
            // divisor, the modem's) do nothing.
            p if p == COM1 + 7 => self.scratch = data.last().copied().unwrap_or(0),
            LINE_CONTROL => self.line_control = data.last().copied().unwrap_or(0),
            FIFO => {
                // The long FIFO is turned on only with the divisor latch
                // open, so that no driver of a 16550 does it by accident.
                let value = data.last().copied().unwrap_or(0);
                let long = if self.line_control & DIVISOR_LATCH != 0 { value } else { self.fifo };
                self.fifo = value & !FIFO_64 | long & FIFO_64;
            }
            p if (COM1 + 1..COM1 + 7).contains(&p) => {}
            DEBUG_EXIT => {
                let value = i32::from(data.first().copied().unwrap_or(0));
                return Action::Exit((value << 1) | 1);
            }
            DEBUGCON => {
                if let Some(e) = self.events.as_mut() {
                    e.guest(data);
                }
            }
            PHASES => {
                if let Some(p) = self.phases.as_mut() {
                    let _ = p.write_all(data);
                    let _ = p.flush();
                }
            }
            CMOS_INDEX => self.cmos_index = data.first().copied().unwrap_or(0) & 0x7f,
            CMOS_DATA => {}
            PCI_ADDRESS if data.len() == 4 => {
                self.pci_address = u32::from_le_bytes(data.try_into().unwrap_or([0; 4]));
            }
            PCI_DATA..=0xcff => {
                if let Some(pci) = &self.pci {
                    pci.config_write(self.pci_address, usize::from(port - PCI_DATA), data);
                }
            }
            input::DATA | input::COMMAND if self.input.is_some() => {
                let (Some(i), Some(&byte)) = (&self.input, data.first()) else {
                    return Action::Continue;
                };
                if port == input::DATA {
                    i.write(byte);
                } else if i.command(byte) {
                    self.notes.push("galavm: the guest restarts the machine: it ends here".into());
                    return Action::Exit(0);
                }
                self.notes.extend(i.take_notes());
            }
            pointer::PORT if self.pointer.is_some() && data.len() == 4 => {
                let word = u32::from_le_bytes(data.try_into().unwrap_or([0; 4]));
                self.notes.extend(self.pointer.as_mut().and_then(|p| p.write(word)));
            }
            // POST codes.
            0x80 => {}
            _ => self.note_unknown(port, true, data.len()),
        }
        Action::Continue
    }

    /// An `in` filling `data`.
    pub fn read(&mut self, port: u16, data: &mut [u8]) {
        if let (Some(pci), PCI_DATA..=0xcff) = (&self.pci, port) {
            return pci.config_read(self.pci_address, usize::from(port - PCI_DATA), data);
        }
        let value: u64 = match port {
            COM1 => 0,
            // Line status: transmitter empty and idle (THRE, TEMT).
            p if p == COM1 + 5 => 0x60,
            p if p == COM1 + 7 => u64::from(self.scratch),
            LINE_CONTROL => u64::from(self.line_control),
            FIFO if self.fifo & FIFO_ON == 0 => u64::from(NONE_PENDING),
            FIFO => u64::from(NONE_PENDING | FIFOS_ENABLED | self.fifo & FIFO_64),
            p if (COM1 + 1..COM1 + 7).contains(&p) => 0,
            p if p == PM_TIMER_PORT => {
                let ns = self.started.elapsed().as_nanos();
                (ns * PM_TIMER_HZ / 1_000_000_000) as u64 & 0xffff_ffff
            }
            CMOS_DATA => u64::from(self.cmos()),
            pointer::PORT if self.pointer.is_some() && data.len() == 4 => u64::from(pointer::THERE),
            DEBUGCON if data.len() == 4 => u64::from(BY_ADDRESS),
            input::DATA | input::COMMAND if self.input.is_some() => {
                self.input.as_ref().map_or(0xff, |i| {
                    u64::from(if port == input::DATA { i.data() } else { i.status() })
                })
            }
            PCI_ADDRESS if self.pci.is_some() => u64::from(self.pci_address),
            // No PCI device answers.
            0xcf8..=0xcff => u64::MAX,
            _ => {
                self.note_unknown(port, false, data.len());
                u64::MAX
            }
        };
        let bytes = value.to_le_bytes();
        for (i, b) in data.iter_mut().enumerate() {
            *b = bytes[i % 8];
        }
    }

    fn cmos(&self) -> u8 {
        let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let (y, mo, d, h, mi, s) = civil(secs);
        let bcd = |v: u64| ((v / 10) << 4 | (v % 10)) as u8;
        match self.cmos_index {
            0x00 => bcd(s),
            0x02 => bcd(mi),
            0x04 => bcd(h),
            0x07 => bcd(d),
            0x08 => bcd(mo),
            0x09 => bcd(y % 100),
            0x32 => bcd(y / 100),
            // Status A: no update in progress; B: 24-hour, BCD.
            0x0a => 0x26,
            0x0b => 0x02,
            0x0d => 0x80,
            _ => 0,
        }
    }
}

/// Seconds since 1970 as (year, month, day, hour, minute, second), UTC
/// (the civil-from-days algorithm of the proleptic Gregorian calendar).
fn civil(secs: u64) -> (u64, u64, u64, u64, u64, u64) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y as u64, m as u64, d as u64, rem / 3600, rem / 60 % 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn serial_exit_and_unknown_ports() {
        let out = Shared::default();
        let mut p = Ports::new(Box::new(out.clone()), None);
        assert_eq!(p.write(COM1, b"gala: boot ok\n"), Action::Continue);
        assert_eq!(out.0.lock().unwrap().as_slice(), b"gala: boot ok\n");
        let mut lsr = [0u8];
        p.read(COM1 + 5, &mut lsr);
        assert_eq!(lsr[0] & 0x20, 0x20);
        p.write(COM1 + 7, &[0x5a]);
        p.read(COM1 + 7, &mut lsr);
        assert_eq!(lsr[0], 0x5a);
        // A 16550's driver gets a 16550; one that asks for the 64 bytes as
        // the 16750's data sheet says is told that it has them.
        let id = |p: &mut Ports| {
            let mut b = [0u8];
            p.read(FIFO, &mut b);
            b[0]
        };
        assert_eq!(id(&mut p), 0x01);
        p.write(FIFO, &[0xe7]);
        assert_eq!(id(&mut p), 0xc1);
        p.write(LINE_CONTROL, &[DIVISOR_LATCH]);
        p.write(FIFO, &[0xe7]);
        assert_eq!(id(&mut p), 0xe1);
        p.write(LINE_CONTROL, &[0x03]);
        assert_eq!(id(&mut p), 0xe1);
        // qemu_exit's success: QEMU's (code << 1) | 1.
        assert_eq!(p.write(DEBUG_EXIT, &[0x10]), Action::Exit(33));
        let mut b = [0u8; 2];
        p.read(0x1234, &mut b);
        p.read(0x1234, &mut b);
        assert_eq!(b, [0xff, 0xff]);
        let notes = p.take_notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("0x1234: a read of 2 byte(s)"));
    }

    #[test]
    fn events_and_boot_phases_go_to_their_files() {
        let (events, phases) = (Shared::default(), Shared::default());
        let mut p = Ports::new(Box::new(std::io::sink()), Some(Box::new(events.clone())))
            .with_phases(Box::new(phases.clone()));
        p.write(DEBUGCON, b"{\"event\":1}\n");
        p.write(PHASES, b"phase memory cpu 0 tsc 1\n");
        assert_eq!(events.0.lock().unwrap().as_slice(), b"{\"event\":1}\n");
        assert_eq!(phases.0.lock().unwrap().as_slice(), b"phase memory cpu 0 tsc 1\n");
        // Neither is an unmodelled port.
        assert!(p.take_notes().is_empty());
    }

    #[test]
    fn the_pm_timer_counts_at_its_rate() {
        let mut p = Ports::new(Box::new(std::io::sink()), None);
        let read = |p: &mut Ports| {
            let mut b = [0u8; 4];
            p.read(PM_TIMER_PORT, &mut b);
            u32::from_le_bytes(b)
        };
        let a = read(&mut p);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let ticks = read(&mut p).wrapping_sub(a);
        // 20 ms is 71591 ticks; the sleep may run long.
        assert!((71_000..400_000).contains(&ticks), "{ticks}");
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil(0), (1970, 1, 1, 0, 0, 0));
        // 2026-12-13 10:20:30 UTC.
        assert_eq!(civil(1_797_157_230), (2026, 12, 13, 10, 20, 30));
        assert_eq!(civil(951_782_400), (2000, 2, 29, 0, 0, 0));
    }
}
