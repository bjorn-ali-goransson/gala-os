//! The radio of a Raspberry Pi Pico 2 W, a CYW43439, for Bluetooth alone:
//! its start, and its controller's packets (`Hci`).
//!
//! Two pins matter: a clock, and one wire for data both ways ("gSPI"). A
//! transfer is a command word, the data, and the chip's status. Behind it
//! lies the chip's own bus, of which a window of 32 KB is seen at a time.
//! The start gives the Wi-Fi processor its firmware and settings, for the
//! Bluetooth one shares its memory, then the Bluetooth processor the
//! patches of its own. From then on HCI packets go through two rings of
//! 4 KB in that shared memory.
//!
//! While no transfer runs, the data wire is the chip's word that it has
//! something. `receive` looks at it, which costs one read of a register,
//! and asks the chip itself only then, or ten times a second in case the
//! wire's word was missed. A PIO moves the bits and the processor waits for
//! it: no DMA channel, no interrupt handler, no buffer; the firmware is
//! read from the flash as it is sent.
//!
//! The order of the steps, the registers and the rings are those of
//! embassy's `cyw43` (THIRD_PARTY.md).

use super::{CLEAR, IO_BANK0, NVIC_ICPR0, NVIC_ISER0, PADS_BANK0, SET, now, sleep};
use crate::board::{Masked, read, write};
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering::Relaxed};
use gala_micro::ble::hci::Hci;

// `WLAN`, `BLUETOOTH` and `NVRAM`, made by build.rs.
include!(concat!(env!("OUT_DIR"), "/radio.rs"));

// --- The wire ---------------------------------------------------------------

/// The chip's power switch, WL_ON.
const POWER: usize = 23;
const DATA: usize = 24;
const SELECT: usize = 25;
const CLOCK: usize = 29;

const SIO: usize = 0xd000_0000;
const IN: usize = SIO + 0x04;
const OUT_SET: usize = SIO + 0x18;
const OUT_CLEAR: usize = SIO + 0x20;
const ENABLE_SET: usize = SIO + 0x38;

/// The pins as the chip wants them to find when its power comes: the data
/// wire low, which chooses this protocol, and not selected.
fn pins() {
    write(OUT_CLEAR, 1 << POWER | 1 << DATA | 1 << CLOCK);
    write(OUT_SET, 1 << SELECT);
    write(ENABLE_SET, 1 << POWER | 1 << DATA | 1 << CLOCK | 1 << SELECT);
    for pin in [POWER, DATA, SELECT, CLOCK] {
        let pad = PADS_BANK0 + 4 + 4 * pin;
        write(pad + CLEAR, 1 << 7 | 0b11 << 2); // output not disabled; no pulls
        // Input enabled, 12 mA, a Schmitt trigger, fast edges.
        write(pad + SET, 1 << 6 | 0b11 << 4 | 1 << 1 | 1);
        write(IO_BANK0 + 8 * pin + 4, 5); // function 5: SIO
        write(pad + CLEAR, 1 << 8); // no longer isolated
    }
}

// The bits are PIO 1's to move, by its state machine 0: by the processor
// they took 2.5 times as long.

const PIO: usize = 0x5030_0000;
const PIO_RESET: u32 = 1 << 12;
const PIO_ENABLE: usize = PIO;
const PIO_FIFOS: usize = PIO + 0x04;
const PIO_SEND: usize = PIO + 0x10;
const PIO_RECEIVE: usize = PIO + 0x20;
/// Inputs the processor's two flip-flops do not delay.
const PIO_DIRECT: usize = PIO + 0x38;
const PIO_PROGRAM: usize = PIO + 0x48;
const PIO_DIVIDER: usize = PIO + 0xc8;
const PIO_WRAP: usize = PIO + 0xcc;
const PIO_SHIFT: usize = PIO + 0xd0;
/// Takes an instruction to run at once.
const PIO_NOW: usize = PIO + 0xd8;
const PIO_PINS: usize = PIO + 0xdc;

/// Of `PIO_FIFOS`: nothing received; no room to send.
const EMPTY: u32 = 1 << 8;
const FULL: u32 = 1 << 16;

/// X + 1 bits out, then Y + 1 bits in. Bit 12 is the clock's level during
/// the instruction. The chip takes a bit at the clock's rise, and this side
/// takes the chip's there too, before it has changed.
const PROGRAM: [u32; 6] = [
    0x6001, // send: out pins, 1    clock low
    0x1040, //       jmp x-- send   high
    0xe080, //       set pindirs, 0 low
    0xa042, //       nop            low
    0x5001, // get:  in pins, 1     high
    0x0084, //       jmp y-- get    low
];
const PULL: u32 = 0x80a0;
const TO_X: u32 = 0x6020;
const TO_Y: u32 = 0x6040;
const DRIVE: u32 = 0xe081;
const JUMP: u32 = 0x0000;

/// The PIO's cycle in clk_sys's; a bit takes two. 25 MHz, half of what the
/// chip allows: the wire has no more room than that on every board.
const DIVIDER: u32 = 3;

/// Hands the clock and the data wire to the PIO.
fn wire() -> Result<(), Trouble> {
    if !super::restart(PIO_RESET) {
        return Err(Trouble { what: "the PIO's reset, done", read: 0, want: PIO_RESET });
    }
    for (n, instruction) in PROGRAM.iter().enumerate() {
        write(PIO_PROGRAM + 4 * n, *instruction);
    }
    write(PIO_DIVIDER, DIVIDER << 16);
    write(PIO_WRAP, (PROGRAM.len() as u32 - 1) << 12);
    // Words of 32 bits, the highest first, to and from the FIFOs unasked.
    write(PIO_SHIFT, 1 << 16 | 1 << 17);
    write(PIO_DIRECT, 1 << DATA);
    // One pin each to set, to send, to receive, and beside: first the clock
    // alone, to make it an output.
    write(PIO_PINS, (CLOCK as u32) << 5 | 1 << 26);
    write(PIO_NOW, DRIVE);
    let (data, clock) = (DATA as u32, CLOCK as u32);
    let bases = data | data << 5 | clock << 10 | data << 15;
    write(PIO_PINS, bases | 1 << 20 | 1 << 26 | 1 << 29);
    for pin in [DATA, CLOCK] {
        write(IO_BANK0 + 8 * pin + 4, 7); // function 7: PIO 1
    }
    Ok(())
}

/// One transfer: a command, words, and the chip's status. The caller sends
/// and receives as many words as it said.
struct Transfer;

impl Transfer {
    fn new(command: u32, send: usize, receive: usize) -> Self {
        write(PIO_ENABLE, 0);
        write(OUT_CLEAR, 1 << SELECT);
        for (words, to) in [(send, TO_X), (receive, TO_Y)] {
            write(PIO_SEND, 32 * (words as u32 + 1) - 1);
            write(PIO_NOW, PULL);
            write(PIO_NOW, to);
        }
        write(PIO_NOW, DRIVE);
        write(PIO_NOW, JUMP);
        write(PIO_ENABLE, 1);
        let transfer = Transfer;
        transfer.send(command);
        transfer
    }

    #[inline(always)]
    fn send(&self, word: u32) {
        while read(PIO_FIFOS) & FULL != 0 {}
        write(PIO_SEND, word);
    }

    #[inline(always)]
    fn receive(&self) -> u32 {
        while read(PIO_FIFOS) & EMPTY != 0 {}
        read(PIO_RECEIVE)
    }

    /// Ends it: the chip's status.
    fn end(self) -> u32 {
        let status = self.receive();
        write(OUT_SET, 1 << SELECT);
        status
    }
}

/// The chip has something to say. Only between transfers.
fn calls() -> bool {
    read(IN) >> DATA & 1 != 0
}

// --- The chip's registers ---------------------------------------------------

/// The parts of the chip a command may name.
const BUS: u32 = 0;
const BACKPLANE: u32 = 1;

/// Registers of `BUS`.
const BUS_CONTROL: u32 = 0x00;
const BUS_INTERRUPT: u32 = 0x04;
const BUS_INTERRUPT_ENABLE: u32 = 0x06;
const BUS_STATUS: u32 = 0x08;
const BUS_TEST: u32 = 0x14;
const BUS_SCRATCH: u32 = 0x18;
const BUS_DELAY: u32 = 0x1d;

/// Words of 32 bits, data at the clock's rise, the data wire high when the
/// chip calls, awake; a delay of 4 bytes; the status after each transfer.
const CONTROL: u32 = 1 | 1 << 4 | 1 << 5 | 1 << 7 | 4 << 8 | 0b11 << 16;
const TEST: u32 = 0xfeed_bead;
const SCRATCH: u32 = 0x1234_5678;

/// Registers of `BACKPLANE` that are there whatever the window.
const WATERMARK: u32 = 0x1_0008;
const WINDOW: u32 = 0x1_000a;
const CLOCKS: u32 = 0x1_000e;
const PULLS: u32 = 0x1_000f;

/// Addresses on the chip's own bus.
const CHIP_ID: u32 = 0x1800_0000;
const BT_CONTROL: u32 = 0x1800_0c7c;
const SHARED_BASE: u32 = 0x1800_0d68;
const HOST_CONTROL: u32 = 0x1800_0d6c;
const INTERRUPT: u32 = 0x1800_2020;
const INTERRUPT_MASK: u32 = 0x1800_2024;
const MEMORY_BANK: u32 = 0x1800_4010;
const MEMORY_POWER: u32 = 0x1800_4044;
/// The processor's and its memory's wrappers: what holds them in reset.
const WLAN_CORE: u32 = 0x1810_3000;
const MEMORY_CORE: u32 = 0x1810_4000;
const CORE_CONTROL: u32 = 0x408;
const CORE_RESET: u32 = 0x800;
const BT_MEMORY: u32 = 0x1900_0000;
const BT_POWER: u32 = BT_MEMORY + 0x64_0894;

/// The Wi-Fi processor's memory starts at 0.
const MEMORY: u32 = 512 << 10;

/// Of `BT_CONTROL`: its firmware runs; it is awake.
const FIRMWARE_READY: u32 = 1 << 24;
const AWAKE: u32 = 1 << 8;
/// Of `HOST_CONTROL`: this side changed a ring; stay awake; it is ready.
const CHANGED: u32 = 1 << 1;
const WAKE: u32 = 1 << 17;
const HOST_READY: u32 = 1 << 24;
/// Of `INTERRUPT`: the controller changed a ring.
const RING_CHANGED: u32 = 1 << 5;

/// What a transfer to or from the backplane may carry, and the boundary it
/// may not cross.
const MOST: usize = 64;
const PAGE: u32 = 0x1000;
/// The words the chip sends ahead of what is read from the backplane, for
/// the time that takes it.
const DELAY: usize = 4;

struct Chip {
    /// The window's place, once it is known.
    window: Option<u32>,
}

impl Chip {
    fn command(write: bool, part: u32, address: u32, bytes: usize) -> u32 {
        u32::from(write) << 31 | 1 << 30 | part << 28 | (address & 0x1_ffff) << 11 | bytes as u32
    }

    fn put(&mut self, part: u32, address: u32, bytes: usize, value: u32) {
        let transfer = Transfer::new(Self::command(true, part, address, bytes), 1, 0);
        transfer.send(value);
        transfer.end();
    }

    fn get(&mut self, part: u32, address: u32, bytes: usize) -> u32 {
        let ahead = if part == BACKPLANE { DELAY } else { 0 };
        let transfer = Transfer::new(Self::command(false, part, address, bytes), 0, ahead + 1);
        for _ in 0..ahead {
            transfer.receive();
        }
        let value = transfer.receive();
        transfer.end();
        value & u32::MAX >> (32 - 8 * bytes)
    }

    /// Before the chip knows words of 32 bits it takes their halves the
    /// other way round.
    fn put_early(&mut self, address: u32, value: u32) {
        let transfer = Transfer::new(Self::command(true, BUS, address, 4).rotate_left(16), 1, 0);
        transfer.send(value.rotate_left(16));
        transfer.end();
    }

    fn get_early(&mut self, address: u32) -> u32 {
        let transfer = Transfer::new(Self::command(false, BUS, address, 4).rotate_left(16), 0, 1);
        let value = transfer.receive();
        transfer.end();
        value.rotate_left(16)
    }

    /// The window over that address: the address in it, for transfers of
    /// that many bytes.
    fn window(&mut self, address: u32, bytes: usize) -> u32 {
        let window = address & !0x7fff;
        for byte in 1..4 {
            let part = window >> (8 * byte) & 0xff;
            if self.window.is_none_or(|w| w >> (8 * byte) & 0xff != part) {
                self.put(BACKPLANE, WINDOW + byte - 1, 1, part);
            }
        }
        self.window = Some(window);
        address & 0x7fff | if bytes >= 4 { 0x8000 } else { 0 }
    }

    fn write(&mut self, address: u32, bytes: usize, value: u32) {
        let at = self.window(address, bytes);
        self.put(BACKPLANE, at, bytes, value);
    }

    fn read(&mut self, address: u32, bytes: usize) -> u32 {
        let at = self.window(address, bytes);
        self.get(BACKPLANE, at, bytes)
    }

    fn write32(&mut self, address: u32, value: u32) {
        self.write(address, 4, value);
    }

    fn read32(&mut self, address: u32) -> u32 {
        self.read(address, 4)
    }

    /// Bytes from an address that is a multiple of 4; zeros fill the last
    /// word.
    fn write_all(&mut self, mut address: u32, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let room = (PAGE - address % PAGE) as usize;
            let (part, rest) = bytes.split_at(bytes.len().min(MOST).min(room));
            let len = part.len().next_multiple_of(4);
            let at = self.window(address, len);
            let transfer = Transfer::new(Self::command(true, BACKPLANE, at, len), len / 4, 0);
            for word in part.chunks(4) {
                let mut four = [0; 4];
                four[..word.len()].copy_from_slice(word);
                transfer.send(u32::from_le_bytes(four));
            }
            transfer.end();
            address += part.len() as u32;
            bytes = rest;
        }
    }

    /// As `write_all`.
    fn read_all(&mut self, mut address: u32, mut bytes: &mut [u8]) {
        while !bytes.is_empty() {
            let room = (PAGE - address % PAGE) as usize;
            let len = bytes.len().min(MOST).min(room);
            let (part, rest) = bytes.split_at_mut(len);
            let at = self.window(address, len.next_multiple_of(4));
            let command = Self::command(false, BACKPLANE, at, len.next_multiple_of(4));
            let transfer = Transfer::new(command, 0, DELAY + len.div_ceil(4));
            for _ in 0..DELAY {
                transfer.receive();
            }
            for word in part.chunks_mut(4) {
                word.copy_from_slice(&transfer.receive().to_le_bytes()[..word.len()]);
            }
            transfer.end();
            address += len as u32;
            bytes = rest;
        }
    }
}

// --- The start --------------------------------------------------------------

/// The step of the start that failed, and what was read there against what
/// a working one gives.
pub struct Trouble {
    what: &'static str,
    read: u32,
    want: u32,
}

impl fmt::Display for Trouble {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:#x}, not {:#x}", self.what, self.read, self.want)
    }
}

fn wait(ms: u32) {
    let end = now() + u64::from(ms) * 10_000;
    while now() < end {
        let _masked = Masked::new();
        sleep(Some(end));
    }
}

/// Reads until the bits are as wanted, that long.
fn until(
    what: &'static str,
    ms: u32,
    (mask, want): (u32, u32),
    mut value: impl FnMut() -> u32,
) -> Result<(), Trouble> {
    let end = now() + u64::from(ms) * 10_000;
    loop {
        // The time first: a last look comes after it is over.
        let over = now() > end;
        let read = value();
        if read & mask == want {
            return Ok(());
        }
        if over {
            return Err(Trouble { what, read, want });
        }
    }
}

impl Chip {
    /// Power, and a word of 32 bits both ways.
    fn wake(&mut self) -> Result<(), Trouble> {
        pins();
        wait(20);
        write(OUT_SET, 1 << POWER);
        wait(250);
        // From now on the data wire is the chip's while nothing is sent.
        wire()?;
        until("its test register", 500, (!0, TEST), || self.get_early(BUS_TEST))?;
        self.put_early(BUS_SCRATCH, SCRATCH);
        until("what was written to it", 0, (!0, SCRATCH), || self.get_early(BUS_SCRATCH))?;
        self.put_early(BUS_CONTROL, CONTROL);
        until("its test register, in whole words", 0, (!0, TEST), || self.get(BUS, BUS_TEST, 4))?;
        self.put(BUS, BUS_DELAY, 1, 4 * DELAY as u32);
        // The errors of before are over; a 1 takes one back.
        self.put(BUS, BUS_INTERRUPT, 1, 1 | 1 << 3 | 1 << 4 | 1 << 7);
        // It calls for the backplane's interrupts alone: Wi-Fi's packets
        // are nobody's here.
        self.put(BUS, BUS_INTERRUPT_ENABLE, 2, 1 << 13);
        // The slow clock, for as long as it takes to ask for it.
        self.put(BACKPLANE, CLOCKS, 1, 1 << 3);
        until("its slow clock", 100, (1 << 6, 1 << 6), || self.get(BACKPLANE, CLOCKS, 1))?;
        self.put(BACKPLANE, CLOCKS, 1, 0);
        until("its number", 0, (0xffff, 43439), || self.read(CHIP_ID, 2))
    }

    /// Holds a core in reset.
    fn stop(&mut self, core: u32) {
        if self.read(core + CORE_RESET, 1) & 1 != 0 {
            return;
        }
        self.write(core + CORE_CONTROL, 1, 0);
        self.read(core + CORE_CONTROL, 1);
        wait(1);
        self.write(core + CORE_RESET, 1, 1);
        self.read(core + CORE_RESET, 1);
    }

    /// Out of reset, its clock forced on meanwhile.
    fn go(&mut self, core: u32) {
        self.stop(core);
        self.write(core + CORE_CONTROL, 1, 0b11);
        self.read(core + CORE_CONTROL, 1);
        self.write(core + CORE_RESET, 1, 0);
        wait(1);
        self.write(core + CORE_CONTROL, 1, 0b01);
        self.read(core + CORE_CONTROL, 1);
        wait(1);
    }

    /// Compares four places of what was written, 16 bytes each.
    fn check(&mut self, what: &'static str, address: u32, bytes: &[u8]) -> Result<(), Trouble> {
        let last = bytes.len().saturating_sub(16) & !3;
        for at in [0, (last / 3) & !3, (last * 2 / 3) & !3, last] {
            for (n, want) in bytes[at..].chunks_exact(4).take(4).enumerate() {
                let want = u32::from_le_bytes([want[0], want[1], want[2], want[3]]);
                let at = address + (at + 4 * n) as u32;
                until(what, 0, (!0, want), || self.read32(at))?;
            }
        }
        Ok(())
    }

    /// The Wi-Fi processor runs its firmware.
    fn start_wlan(&mut self) -> Result<(), Trouble> {
        self.stop(WLAN_CORE);
        self.go(MEMORY_CORE);
        // The memory's bank 3 where the firmware expects it.
        self.write32(MEMORY_BANK, 3);
        self.write32(MEMORY_POWER, 0);
        self.write_all(0, &WLAN);
        self.check("its firmware, read back", 0, &WLAN)?;
        // The settings end where the memory does, before their length.
        let at = MEMORY - 4 - NVRAM.len() as u32;
        self.write_all(at, &NVRAM);
        self.check("its settings, read back", at, &NVRAM)?;
        let words = NVRAM.len() as u32 / 4;
        self.write32(MEMORY - 4, !words << 16 | words);
        self.go(WLAN_CORE);
        until("its processor's clock", 0, (0b11, 0b01), || self.read(WLAN_CORE + CORE_CONTROL, 1))?;
        until("its processor's reset", 0, (1, 0), || self.read(WLAN_CORE + CORE_RESET, 1))?;
        // Its firmware asks for the fast clock.
        until("its firmware's fast clock", 500, (1 << 7, 1 << 7), || {
            self.get(BACKPLANE, CLOCKS, 1)
        })?;
        self.write32(INTERRUPT_MASK, RING_CHANGED);
        self.put(BACKPLANE, WATERMARK, 1, 0x20);
        until("its firmware's readiness", 1000, (1 << 5, 1 << 5), || self.get(BUS, BUS_STATUS, 4))?;
        self.put(BACKPLANE, PULLS, 1, 0);
        self.get(BACKPLANE, PULLS, 1);
        self.put(BACKPLANE, CLOCKS, 1, 1 << 4);
        until("its fast clock", 500, (1 << 7, 1 << 7), || self.get(BACKPLANE, CLOCKS, 1))
    }

    /// The Bluetooth processor's patches: its file's version, a byte, and
    /// records of a length, an address of 16 bits, a kind and the data.
    fn patch_bluetooth(&mut self) -> Result<(), Trouble> {
        const WHAT: &str = "the Bluetooth firmware's record at that place";
        let mut at = usize::from(BLUETOOTH[0]) + 2;
        // Added to a record's address.
        let mut base = 0u32;
        loop {
            let bad = |kind: u8| Trouble { what: WHAT, read: at as u32, want: kind.into() };
            let head = BLUETOOTH.get(at..at + 4).ok_or(bad(0))?;
            let &[len, high, low, kind] = head else { return Err(bad(0)) };
            if len == 0 {
                return Ok(());
            }
            let data = BLUETOOTH.get(at + 4..at + 4 + usize::from(len)).ok_or(bad(kind))?;
            let number = |n: usize| data.iter().take(n).fold(0, |v, &b| v << 8 | u32::from(b));
            match kind {
                0 => {
                    let to = base.wrapping_add(u32::from(high) << 8 | u32::from(low));
                    self.write_any(BT_MEMORY.wrapping_add(to), data);
                }
                2 => base = number(2) << 4,
                4 => base = number(2) << 16,
                5 => base = number(4),
                _ => {}
            }
            at += 4 + usize::from(len);
        }
    }

    /// At most 255 bytes to any address: the words at the ends keep what
    /// they had beside them.
    fn write_any(&mut self, address: u32, bytes: &[u8]) {
        let mut words = [0; 264];
        let first = address & !3;
        let before = (address - first) as usize;
        let len = (before + bytes.len()).next_multiple_of(4);
        if len == 0 || len > words.len() {
            return;
        }
        for at in [0, len - 4] {
            let there = self.read32(first + at as u32);
            words[at..at + 4].copy_from_slice(&there.to_le_bytes());
        }
        words[before..before + bytes.len()].copy_from_slice(bytes);
        self.write_all(first, &words[..len]);
    }
}

// --- The controller's packets -----------------------------------------------

/// The rings from `SHARED_BASE` on: the controller's half, and how far each
/// side has written and read.
const RING: u32 = 0x1000;
const FROM_CHIP: u32 = 0x1000;
const TO_CHIP_WRITTEN: u32 = 0x2000;
const TO_CHIP_READ: u32 = 0x2004;
const FROM_CHIP_WRITTEN: u32 = 0x2008;
const FROM_CHIP_READ: u32 = 0x200c;

/// How long `receive` trusts the wire's silence, in 100 ns.
const SILENCE: u64 = 100 * 10_000;
/// How often a ring's contents may make no sense before they are given up.
const PATIENCE: u32 = 16;

/// What became of the packets, for the log.
#[derive(Default)]
pub struct Counts {
    pub sent: u32,
    pub received: u32,
    /// Refused: the ring was full or the controller asleep.
    pub refused: u32,
    /// Longer than the reader's buffer.
    pub dropped: u32,
    /// Lengths in the ring that cannot be.
    pub torn: u32,
    /// Found without the wire's word, up to `SILENCE` late.
    pub late: u32,
}

impl fmt::Display for Counts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} packets sent, {} received, {} refused, {} dropped, {} torn, {} late",
            self.sent, self.received, self.refused, self.dropped, self.torn, self.late
        )
    }
}

/// The controller, once it runs.
pub struct Radio {
    chip: Chip,
    /// The rings' place.
    shared: u32,
    /// What this side has in `HOST_CONTROL`: it alone writes it, and what
    /// the chip gives back is not to be trusted while it is busy.
    host: u32,
    written: u32,
    read: u32,
    /// The ring may hold more.
    more: bool,
    /// When to ask the chip although it has not called.
    ask: u64,
    /// Times in a row that the ring made no sense.
    nonsense: u32,
    pub counts: Counts,
}

/// Somebody has sent it something, and so will take what it says: `idle`
/// ends when it calls.
static USED: AtomicBool = AtomicBool::new(false);

impl Radio {
    /// Takes about half a second. On a board without the radio, or with one
    /// that fails, it is off afterwards.
    pub fn start() -> Result<Radio, Trouble> {
        let mut chip = Chip { window: None };
        let radio = chip.wake().and_then(|()| chip.start_wlan()).and_then(|()| Self::new(chip));
        if radio.is_err() {
            write(OUT_CLEAR, 1 << POWER);
        }
        radio
    }

    fn new(mut chip: Chip) -> Result<Radio, Trouble> {
        chip.write32(BT_POWER, 0b11);
        wait(2);
        chip.patch_bluetooth()?;
        let ready = (FIRMWARE_READY, FIRMWARE_READY);
        until("its Bluetooth firmware's readiness", 300, ready, || chip.read32(BT_CONTROL))?;
        let shared = chip.read32(SHARED_BASE);
        if shared == 0 || !shared.is_multiple_of(4) {
            return Err(Trouble { what: "the rings' place", read: shared, want: 4 });
        }
        for end in [TO_CHIP_WRITTEN, TO_CHIP_READ, FROM_CHIP_WRITTEN, FROM_CHIP_READ] {
            chip.write32(shared + end, 0);
        }
        until("its Bluetooth awake", 300, (AWAKE, AWAKE), || chip.read32(BT_CONTROL))?;
        let mut radio = Radio {
            chip,
            shared,
            host: 0,
            written: 0,
            read: 0,
            more: false,
            ask: 0,
            nonsense: 0,
            counts: Counts::default(),
        };
        radio.tell(HOST_READY);
        radio.tell(CHANGED);
        Ok(radio)
    }

    /// Turns bits of `HOST_CONTROL` over.
    fn tell(&mut self, bits: u32) {
        self.host ^= bits;
        self.chip.write32(HOST_CONTROL, self.host);
    }

    /// The controller has read that far, and may write there.
    fn have_read(&mut self, to: u32) {
        self.read = to % RING;
        self.chip.write32(self.shared + FROM_CHIP_READ, self.read);
        self.tell(CHANGED);
    }
}

impl Hci for Radio {
    fn send(&mut self, packet: &[u8]) -> bool {
        let Some((&kind, data)) = packet.split_first() else { return true };
        USED.store(true, Relaxed);
        if self.host & WAKE == 0 {
            self.tell(WAKE);
        }
        let need = 4 + data.len().next_multiple_of(4) as u32;
        // The ring never fills whole: that would look empty.
        let room = |read: u32, written: u32| read.wrapping_sub(written + 4) % RING;
        if self.chip.read32(BT_CONTROL) & AWAKE == 0
            || room(self.chip.read32(self.shared + TO_CHIP_READ), self.written) < need
        {
            self.counts.refused += 1;
            return false;
        }
        let header = (data.len() as u32 | u32::from(kind) << 24).to_le_bytes();
        let ring = self.shared;
        self.chip.write_all(ring + self.written, &header);
        let at = (self.written + 4) % RING;
        let (here, wrapped) = data.split_at(data.len().min((RING - at) as usize));
        self.chip.write_all(ring + at, here);
        self.chip.write_all(ring, wrapped);
        self.written = (self.written + need) % RING;
        self.chip.write32(ring + TO_CHIP_WRITTEN, self.written);
        self.tell(CHANGED);
        self.counts.sent += 1;
        true
    }

    fn receive(&mut self, buf: &mut [u8]) -> Option<usize> {
        if !self.more {
            let called = calls();
            if !called && now() < self.ask {
                return None;
            }
            self.ask = now() + SILENCE;
            if self.chip.read32(INTERRUPT) & RING_CHANGED == 0 {
                return None;
            }
            // Taken back before the ring is read: what comes now calls anew.
            self.chip.write32(INTERRUPT, RING_CHANGED);
            self.more = true;
            self.counts.late += u32::from(!called);
        }
        let written = self.chip.read32(self.shared + FROM_CHIP_WRITTEN);
        let there = written.wrapping_sub(self.read) % RING;
        if there == 0 {
            self.more = false;
            return None;
        }
        let ring = self.shared + FROM_CHIP;
        let header = self.chip.read32(ring + self.read);
        let len = (header & 0xff_ffff) as usize;
        let need = 4 + len.next_multiple_of(4) as u32;
        if written >= RING || there < need {
            // The next look may find it whole. If none does, all that is
            // there goes: nothing says where the next packet starts.
            self.counts.torn += 1;
            self.nonsense += 1;
            if self.nonsense >= PATIENCE {
                self.nonsense = 0;
                self.have_read(written);
            }
            return None;
        }
        self.nonsense = 0;
        let fits = buf.len() > len;
        if fits {
            let (kind, data) = buf[..=len].split_at_mut(1);
            kind[0] = (header >> 24) as u8;
            let at = (self.read + 4) % RING;
            let (here, wrapped) = data.split_at_mut(len.min((RING - at) as usize));
            self.chip.read_all(ring + at, here);
            self.chip.read_all(ring, wrapped);
            self.counts.received += 1;
        } else {
            self.counts.dropped += 1;
        }
        self.have_read(self.read + need);
        fits.then_some(len + 1)
    }
}

// --- For `idle` -------------------------------------------------------------

/// GP24's four bits (level high is the second) for processor 0, and the
/// interrupt of all pins.
const WAKES: usize = IO_BANK0 + 0x254;
const WAKES_CALL: u32 = 1 << 1;
const PINS_IRQ: u32 = 1 << 21;

/// The radio has something for `receive`.
pub fn waits() -> bool {
    USED.load(Relaxed) && calls()
}

/// Whether its call ends the processor's sleep. Only with interrupts
/// masked: nothing handles this one.
pub fn wakes(yes: bool) {
    if !USED.load(Relaxed) {
        return;
    }
    if yes {
        write(WAKES + SET, WAKES_CALL);
        write(NVIC_ISER0, PINS_IRQ);
    } else {
        write(WAKES + CLEAR, WAKES_CALL);
        write(NVIC_ICER0, PINS_IRQ);
        write(NVIC_ICPR0, PINS_IRQ);
    }
}

const NVIC_ICER0: usize = 0xe000_e180;

// --- The start's word in the log --------------------------------------------

/// Starts it, and says how that went. None: the board goes on without.
pub fn start() -> Option<Radio> {
    let began = now();
    match Radio::start() {
        Ok(radio) => {
            log!("radio: started in {} ms", (now() - began) / 10_000);
            Some(radio)
        }
        Err(why) => {
            log!("radio: none: {why}");
            None
        }
    }
}

/// GALA_MICRO_FAULT=bluetooth: what the controller says of itself, and the
/// devices it hears, before the programs run.
pub fn show() {
    let Some(mut radio) = start() else { return };
    let mut packet = [0; 260];
    let reset = ask(&mut radio, &mut packet, &[1, 0x03, 0x0c, 0]);
    let address = ask(&mut radio, &mut packet, &[1, 0x09, 0x10, 0]);
    match (reset, address) {
        (Some([0, ..]), Some([0, address @ ..])) => {
            log!("radio: reset; its address is {}", Address(address));
        }
        _ => {
            log!("radio: no answer to a reset ({reset:x?}) or for its address ({address:x?})");
        }
    }
    // More than either ring holds: AES of FIPS 197's example, C.1, each
    // answer compared. HCI has the last byte first.
    let mut command = [0; 36];
    command[..4].copy_from_slice(&[1, 0x17, 0x20, 32]);
    for n in 0..16u8 {
        command[4 + usize::from(n)] = 15 - n;
        command[20 + usize::from(n)] = (15 - n) * 0x11;
    }
    let right = (0..AES_ROUNDS)
        .filter(|_| {
            ask(&mut radio, &mut packet, &command) == Some([0, 0x5a, 0xc5, 0xb4, 0x70, 0x80, 0xb7])
        })
        .count();
    log!("radio: AES: {right} of {AES_ROUNDS} answers right");
    // Every LE event; a passive scan, all the time, each device once.
    for command in [
        &[1, 0x01, 0x20, 8, 0x1f, 0, 0, 0, 0, 0, 0, 0][..],
        &[1, 0x0b, 0x20, 7, 0, 0x60, 0, 0x60, 0, 0, 0],
        &[1, 0x0c, 0x20, 2, 1, 0],
    ] {
        let answer = ask(&mut radio, &mut packet, command);
        if !matches!(answer, Some([0, ..])) {
            log!("radio: command {:x?}: {answer:x?}", &command[1..3]);
        }
    }
    let mut heard = [[0; 6]; 16];
    let mut count = 0;
    // The longest `receive` with a packet and without, for what it keeps a
    // program waiting.
    let mut longest = [0; 2];
    let end = now() + 2000 * 10_000;
    while now() < end && count < heard.len() {
        let before = now();
        let got = radio.receive(&mut packet);
        let took = &mut longest[usize::from(got.is_none())];
        *took = (now() - before).max(*took);
        let Some(len) = got else {
            super::idle(Some(end));
            continue;
        };
        // An advertisement: LE event 2, one report, two kinds, the address.
        let [4, 0x3e, _, 2, 1, _, _, a, b, c, d, e, f, rest @ ..] = &packet[..len] else {
            continue;
        };
        let address = [*a, *b, *c, *d, *e, *f];
        if !heard[..count].contains(&address) {
            heard[count] = address;
            count += 1;
            let strength = rest.last().map_or(0, |&s| s as i8);
            log!("radio: heard {}, {strength} dBm", Address(address));
        }
    }
    ask(&mut radio, &mut packet, &[1, 0x0c, 0x20, 2, 0, 0]);
    log!("radio: {}", radio.counts);
    log!("radio: at most {} us for a packet, {} us for a look", longest[0] / 10, longest[1] / 10);
}

/// 40 bytes to the controller and 28 back, each time.
const AES_ROUNDS: usize = 200;

/// A command's answer, event 14: how many more commands may come, which one
/// it was, and its first bytes.
fn ask(radio: &mut Radio, packet: &mut [u8], command: &[u8]) -> Option<[u8; 7]> {
    let end = now() + 1000 * 10_000;
    while !radio.send(command) {
        if now() > end {
            return None;
        }
    }
    while now() < end {
        let Some(len) = radio.receive(packet) else {
            super::idle(Some(end));
            continue;
        };
        if let [4, 14, _, _, a, b, answer @ ..] = &packet[..len]
            && command.get(1..3) == Some(&[*a, *b])
        {
            let mut seven = [0; 7];
            seven.iter_mut().zip(answer).for_each(|(to, from)| *to = *from);
            return Some(seven);
        }
    }
    None
}

/// As people write it: the last byte first.
struct Address([u8; 6]);

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{g:02x}:{e:02x}:{d:02x}:{c:02x}:{b:02x}:{a:02x}")
    }
}
