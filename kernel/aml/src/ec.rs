//! The embedded controller (ACPI 6.5 chapter 12, "ACPI Embedded
//! Controller Interface Specification"): the microcontroller a laptop's
//! battery, AC adapter, lid and hot keys sit behind. The OS reaches it
//! through two registers: EC_SC (command writes, status reads) and
//! EC_DATA (12.2). Its AML reaches it through EmbeddedControl operation
//! regions (a byte address space of 256, 12.3), whose accesses the OS
//! turns into the EC's commands; and the EC asks for attention with its
//! GPE (the EC device's `_GPE`, or the ECDT's GPE_BIT), after which the
//! OS asks it what happened (QR_EC) and runs the query's `_Qxx` method
//! (12.11).
//!
//! - **The protocol** (12.2, 12.3): a byte is written (a command to
//!   EC_SC, anything else to EC_DATA) only with IBF clear, and EC_DATA
//!   read only with OBF set; RD_EC is the command, the address, then the
//!   byte read back; WR_EC the command, the address and the byte; QR_EC
//!   the command and the query value read back (0: none), which clears
//!   SCI_EVT once the EC has no more. A byte left in EC_DATA before a
//!   command (OBF set) is read and dropped first (logged). Each wait is
//!   bounded (`WAIT_US`: the specification gives no bound; an EC answers
//!   in microseconds to a millisecond), and one that runs out ends the
//!   access with an error naming the command, what it waited for and the
//!   status it saw.
//! - **Who talks to it**: the acpi thread alone (the interpreter's
//!   EmbeddedControl region, `read`/`write`; the GPE's queries), so a
//!   transaction is never interleaved with another.
//! - **The transport** is a trait (`Port`): the machine's I/O ports, or
//!   gala's model of an EC's firmware (`model`), which speaks the same
//!   protocol byte by byte, with the EC's delays (its firmware acts only
//!   after some status reads), and counts every byte the OS got wrong
//!   (written with IBF set, read with OBF clear). The host tests run the
//!   driver against the model; the kernel's `ec=sim` boots gala's SSDT
//!   with an EC (`fixtures/ec.asl`) on it, QEMU having no EC.
//!
//! Here as part of the interpreter's crate (no `unsafe`, host-tested):
//! the kernel's side gives the transport and runs it
//! (ARCHITECTURE "ACPI in the kernel").

/// EC_SC's status bits (12.2.1).
pub const OBF: u8 = 1 << 0;
pub const IBF: u8 = 1 << 1;
pub const CMD: u8 = 1 << 3;
pub const BURST: u8 = 1 << 4;
pub const SCI_EVT: u8 = 1 << 5;
pub const SMI_EVT: u8 = 1 << 6;

/// The commands (12.3).
pub const RD_EC: u8 = 0x80;
pub const WR_EC: u8 = 0x81;
pub const BE_EC: u8 = 0x82;
pub const BD_EC: u8 = 0x83;
pub const QR_EC: u8 = 0x84;
/// BE_EC's answer.
pub const BURST_ACK: u8 = 0x90;

/// How long one wait for IBF or OBF may take (microseconds).
pub const WAIT_US: u64 = 100_000;
/// The most queries taken for one GPE (an EC that keeps SCI_EVT set
/// forever would otherwise hold the acpi thread).
pub const MAX_QUERIES: usize = 16;

/// The EC's two registers, as the OS reaches them.
pub trait Port {
    /// EC_SC read: the status.
    fn status(&mut self) -> u8;
    /// EC_SC write: a command.
    fn command(&mut self, command: u8);
    fn read_data(&mut self) -> u8;
    fn write_data(&mut self, byte: u8);
    /// Microseconds on a clock that only goes forward (the waits).
    fn now_us(&mut self) -> u64;
}

/// Why an access did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeout {
    pub command: u8,
    /// What was waited for: "IBF clear" or "OBF set".
    pub waiting_for: &'static str,
    /// The step of the command it was: "the command", "the address", ...
    pub step: &'static str,
    pub status: u8,
    pub after_us: u64,
}

impl core::fmt::Display for Timeout {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} ({:#04x}): {} not seen before {}, status {:#04x} after {} us",
            name(self.command),
            self.command,
            self.waiting_for,
            self.step,
            self.status,
            self.after_us
        )
    }
}

pub fn name(command: u8) -> &'static str {
    match command {
        RD_EC => "RD_EC",
        WR_EC => "WR_EC",
        BE_EC => "BE_EC",
        BD_EC => "BD_EC",
        QR_EC => "QR_EC",
        _ => "?",
    }
}

/// What the driver did, for the log and the state dump.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub reads: u64,
    pub writes: u64,
    pub queries: u64,
    pub timeouts: u64,
    /// Bytes found waiting in EC_DATA before a command (read and dropped).
    pub stale: u64,
    /// The longest wait for one byte (microseconds).
    pub max_wait_us: u64,
    pub last_timeout: Option<Timeout>,
}

/// The driver over a transport.
pub struct Ec<P> {
    pub port: P,
    pub stats: Stats,
}

impl<P: Port> Ec<P> {
    pub const fn new(port: P) -> Self {
        Ec {
            port,
            stats: Stats {
                reads: 0,
                writes: 0,
                queries: 0,
                timeouts: 0,
                stale: 0,
                max_wait_us: 0,
                last_timeout: None,
            },
        }
    }

    /// Waits until `ready(status)`; the status.
    fn wait(
        &mut self,
        command: u8,
        step: &'static str,
        waiting_for: &'static str,
        ready: impl Fn(u8) -> bool,
    ) -> Result<u8, Timeout> {
        let start = self.port.now_us();
        loop {
            let s = self.port.status();
            let waited = self.port.now_us().saturating_sub(start);
            if ready(s) {
                self.stats.max_wait_us = self.stats.max_wait_us.max(waited);
                return Ok(s);
            }
            if waited > WAIT_US {
                let t = Timeout { command, waiting_for, step, status: s, after_us: waited };
                self.stats.timeouts += 1;
                self.stats.last_timeout = Some(t);
                return Err(t);
            }
            core::hint::spin_loop();
        }
    }

    fn input_free(&mut self, command: u8, step: &'static str) -> Result<u8, Timeout> {
        self.wait(command, step, "IBF clear", |s| s & IBF == 0)
    }

    fn output_full(&mut self, command: u8, step: &'static str) -> Result<(), Timeout> {
        self.wait(command, step, "OBF set", |s| s & OBF != 0).map(|_| ())
    }

    /// Writes `command` once the EC takes input, after dropping a byte
    /// left in EC_DATA.
    fn start(&mut self, command: u8) -> Result<(), Timeout> {
        let s = self.input_free(command, "the command")?;
        if s & OBF != 0 {
            self.port.read_data();
            self.stats.stale += 1;
        }
        self.port.command(command);
        Ok(())
    }

    /// RD_EC: the byte at `address` of the EC's space.
    pub fn read(&mut self, address: u8) -> Result<u8, Timeout> {
        self.start(RD_EC)?;
        self.input_free(RD_EC, "the address")?;
        self.port.write_data(address);
        self.output_full(RD_EC, "the byte read")?;
        self.stats.reads += 1;
        Ok(self.port.read_data())
    }

    /// WR_EC: `byte` to `address`.
    pub fn write(&mut self, address: u8, byte: u8) -> Result<(), Timeout> {
        self.start(WR_EC)?;
        self.input_free(WR_EC, "the address")?;
        self.port.write_data(address);
        self.input_free(WR_EC, "the byte written")?;
        self.port.write_data(byte);
        // Done once the EC took the byte.
        self.input_free(WR_EC, "the end")?;
        self.stats.writes += 1;
        Ok(())
    }

    /// QR_EC: the query value the EC has (0: none).
    pub fn query(&mut self) -> Result<u8, Timeout> {
        self.start(QR_EC)?;
        self.output_full(QR_EC, "the query value")?;
        self.stats.queries += 1;
        Ok(self.port.read_data())
    }

    /// Whether the EC asks for a query (SCI_EVT).
    pub fn event_pending(&mut self) -> bool {
        self.port.status() & SCI_EVT != 0
    }

    /// `width` bits at `address` (little-endian, a byte access each, as
    /// the EC's space is read: 12.3), for an operation region's field.
    pub fn read_bits(&mut self, address: u64, width: u8) -> Result<u64, Option<Timeout>> {
        let mut v = 0u64;
        for i in 0..u64::from(width.div_ceil(8)) {
            let a = u8::try_from(address + i).map_err(|_| None)?;
            v |= u64::from(self.read(a).map_err(Some)?) << (8 * i);
        }
        Ok(v)
    }

    pub fn write_bits(
        &mut self,
        address: u64,
        width: u8,
        value: u64,
    ) -> Result<(), Option<Timeout>> {
        for i in 0..u64::from(width.div_ceil(8)) {
            let a = u8::try_from(address + i).map_err(|_| None)?;
            self.write(a, (value >> (8 * i)) as u8).map_err(Some)?;
        }
        Ok(())
    }
}

/// A model of an EC's firmware, from chapter 12: what the EC does with
/// each byte the OS writes, after `delay` status reads (the
/// microcontroller's time to act), its RAM of 256 bytes and its queue of
/// query values. It counts what the OS did that a real EC would get
/// wrong or lose.
pub mod model {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum State {
        Idle,
        /// RD_EC or WR_EC taken, the address next.
        Address(u8),
        /// WR_EC's address taken, the byte next.
        Byte(u8),
    }

    /// The most queries the model holds.
    const QUEUE: usize = 16;

    pub struct Model {
        pub ram: [u8; 256],
        status: u8,
        /// The byte written and not yet acted on (IBF set).
        input: u8,
        output: u8,
        state: State,
        /// Status reads left before the firmware acts on `input`.
        left: u32,
        pub delay: u32,
        queue: [u8; QUEUE],
        queued: usize,
        /// Bytes written while IBF was set (lost), EC_DATA read with OBF
        /// clear, bytes that came where none was expected, commands it
        /// does not know.
        pub overruns: u64,
        pub underruns: u64,
        pub strays: u64,
        pub unknown: u64,
        /// The GPE line: set when SCI_EVT rises (the platform takes it).
        pub gpe: bool,
        /// A clock for `now_us`: a microsecond a status read.
        pub clock_us: u64,
    }

    impl Model {
        pub const fn new(delay: u32) -> Self {
            Model {
                ram: [0; 256],
                status: 0,
                input: 0,
                output: 0,
                state: State::Idle,
                left: 0,
                delay,
                queue: [0; QUEUE],
                queued: 0,
                overruns: 0,
                underruns: 0,
                strays: 0,
                unknown: 0,
                gpe: false,
                clock_us: 0,
            }
        }

        /// The firmware has something to say: `query` queued, SCI_EVT
        /// set, the GPE raised. False when the queue is full (dropped).
        pub fn raise(&mut self, query: u8) -> bool {
            if self.queued == QUEUE {
                return false;
            }
            self.queue[self.queued] = query;
            self.queued += 1;
            self.status |= SCI_EVT;
            self.gpe = true;
            true
        }

        pub fn pending_queries(&self) -> usize {
            self.queued
        }

        fn take(&mut self, input: u8) -> bool {
            if self.status & IBF != 0 {
                self.overruns += 1;
                return false;
            }
            self.input = input;
            self.status |= IBF;
            self.left = self.delay;
            true
        }

        fn out(&mut self, byte: u8) {
            self.output = byte;
            self.status |= OBF;
        }

        /// The firmware acts on the byte in its input register.
        fn act(&mut self) {
            let byte = self.input;
            let command = self.status & CMD != 0;
            self.status &= !IBF;
            if command {
                match byte {
                    RD_EC | WR_EC => self.state = State::Address(byte),
                    BE_EC => {
                        self.status |= BURST;
                        self.out(BURST_ACK);
                        self.state = State::Idle;
                    }
                    BD_EC => {
                        self.status &= !BURST;
                        self.state = State::Idle;
                    }
                    QR_EC => {
                        let q = if self.queued > 0 {
                            let q = self.queue[0];
                            self.queue.copy_within(1..self.queued, 0);
                            self.queued -= 1;
                            q
                        } else {
                            0
                        };
                        if self.queued == 0 {
                            self.status &= !SCI_EVT;
                        }
                        self.out(q);
                        self.state = State::Idle;
                    }
                    _ => {
                        self.unknown += 1;
                        self.state = State::Idle;
                    }
                }
                return;
            }
            match self.state {
                State::Address(RD_EC) => {
                    self.out(self.ram[usize::from(byte)]);
                    self.state = State::Idle;
                }
                State::Address(_) => self.state = State::Byte(byte),
                State::Byte(address) => {
                    self.ram[usize::from(address)] = byte;
                    self.state = State::Idle;
                }
                State::Idle => self.strays += 1,
            }
        }
    }

    impl Port for Model {
        fn status(&mut self) -> u8 {
            self.clock_us += 1;
            if self.status & IBF != 0 {
                if self.left == 0 {
                    self.act();
                } else {
                    self.left -= 1;
                }
            }
            self.status
        }

        fn command(&mut self, command: u8) {
            if self.take(command) {
                self.status |= CMD;
            }
        }

        fn read_data(&mut self) -> u8 {
            if self.status & OBF == 0 {
                self.underruns += 1;
            }
            self.status &= !OBF;
            self.output
        }

        fn write_data(&mut self, byte: u8) {
            if self.take(byte) {
                self.status &= !CMD;
            }
        }

        fn now_us(&mut self) -> u64 {
            self.clock_us
        }
    }
}

#[cfg(test)]
mod tests {
    use super::model::Model;
    use super::*;

    fn clean(m: &Model) {
        assert_eq!((m.overruns, m.underruns, m.strays, m.unknown), (0, 0, 0, 0));
    }

    /// Reads and writes of the EC's space, at every delay a firmware may
    /// take, without a byte the EC would lose.
    #[test]
    fn reads_and_writes_follow_the_protocol() {
        for delay in [0, 1, 5, 50] {
            let mut ec = Ec::new(Model::new(delay));
            ec.port.ram[0x10] = 0x5a;
            assert_eq!(ec.read(0x10), Ok(0x5a));
            ec.write(0x20, 0xa5).unwrap();
            assert_eq!(ec.port.ram[0x20], 0xa5);
            // A 16-bit field: two byte reads, little-endian.
            ec.port.ram[0x30] = 0x34;
            ec.port.ram[0x31] = 0x12;
            assert_eq!(ec.read_bits(0x30, 16), Ok(0x1234));
            ec.write_bits(0x40, 32, 0xdead_beef).unwrap();
            assert_eq!(ec.port.ram[0x40..0x44], [0xef, 0xbe, 0xad, 0xde]);
            assert_eq!(ec.read_bits(0xff, 16), Err(None), "beyond the EC's 256 bytes");
            clean(&ec.port);
            assert_eq!((ec.stats.reads, ec.stats.writes), (4, 5));
        }
    }

    /// Queries: SCI_EVT set with the GPE while the EC has something to
    /// say, each QR_EC a value in order, cleared with the last, then 0.
    #[test]
    fn queries_come_in_order_and_clear_sci_evt() {
        let mut ec = Ec::new(Model::new(3));
        assert!(!ec.event_pending());
        assert!(ec.port.raise(0x50));
        assert!(ec.port.raise(0x86));
        assert!(ec.port.gpe && ec.event_pending());
        assert_eq!(ec.query(), Ok(0x50));
        assert!(ec.event_pending());
        assert_eq!(ec.query(), Ok(0x86));
        assert!(!ec.event_pending());
        assert_eq!(ec.query(), Ok(0));
        clean(&ec.port);
        assert_eq!(ec.stats.queries, 3);
    }

    /// A byte left in EC_DATA (a burst acknowledgement nobody read) is
    /// dropped before the next command, not taken for its answer.
    #[test]
    fn a_stale_byte_is_dropped_first() {
        let mut m = Model::new(2);
        m.command(BE_EC);
        while m.status() & IBF != 0 {}
        assert_ne!(m.status() & (OBF | BURST), 0);
        m.ram[3] = 7;
        let mut ec = Ec::new(m);
        assert_eq!(ec.read(3), Ok(7));
        assert_eq!(ec.stats.stale, 1);
        clean(&ec.port);
    }

    /// An EC that never answers: the access ends with what it waited for.
    #[test]
    fn a_silent_ec_times_out_with_its_reason() {
        let mut ec = Ec::new(Model::new(u32::MAX));
        let t = ec.read(1).unwrap_err();
        assert_eq!((t.command, t.waiting_for, t.step), (RD_EC, "IBF clear", "the address"));
        assert_eq!(t.status & IBF, IBF);
        assert_eq!(ec.stats.timeouts, 1);
        assert!(t.after_us > WAIT_US);
        let text = std::format!("{t}");
        assert!(text.starts_with("RD_EC (0x80): IBF clear not seen before the address"), "{text}");
    }

    /// The model counts what a careless OS does: a byte written with IBF
    /// set is lost, EC_DATA read with OBF clear is an underrun.
    #[test]
    fn the_model_notices_protocol_errors() {
        let mut m = Model::new(5);
        m.command(RD_EC);
        m.write_data(1);
        assert_eq!(m.overruns, 1);
        m.read_data();
        assert_eq!(m.underruns, 1);
    }
}
