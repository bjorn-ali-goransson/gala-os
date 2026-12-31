//! The RP2350's USB device controller, for the console on the board's own
//! USB port (`gala_micro::cdc`). Its interrupt serves the host while the
//! kernel runs; where interrupts are off (a fault's report, the board's
//! end), whoever writes serves it.

use super::super::{Handler, Masked, read, write};
use super::{PATIENCE, SET};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering::Relaxed};
use gala_micro::cdc::{Cdc, Controller, PACKET, TEXT};

/// The controller's own 4 KB: the last request, a control word for each
/// endpoint's buffer, and the buffers. It has no set and clear addresses.
const DPRAM: usize = 0x5010_0000;
const REGS: usize = 0x5011_0000;
const ADDR_ENDP: usize = REGS;
const MAIN_CTRL: usize = REGS + 0x40;
const SIE_CTRL: usize = REGS + 0x4c;
const SIE_STATUS: usize = REGS + 0x50;
const BUFF_STATUS: usize = REGS + 0x58;
const EP_STALL_ARM: usize = REGS + 0x68;
const USB_MUXING: usize = REGS + 0x74;
const USB_PWR: usize = REGS + 0x78;
const INTE: usize = REGS + 0x90;
const INTS: usize = REGS + 0x98;

/// Bits of INTE and INTS.
const INT_BUFF_STATUS: u32 = 1 << 4;
const INT_BUS_RESET: u32 = 1 << 12;
const INT_SETUP_REQ: u32 = 1 << 16;

/// Bits of a buffer's control word; the length is the lowest ten.
const FULL: u32 = 1 << 15;
const DATA1: u32 = 1 << 13;
const STALL: u32 = 1 << 11;
const AVAILABLE: u32 = 1 << 10;

/// The interrupt's number.
const IRQ: usize = 14;
pub const INTERRUPT: (usize, Handler) = (IRQ, handler);

/// The buffer of an endpoint's one direction, and its control word.
fn buffer(endpoint: u8, to_host: bool) -> (usize, usize) {
    let control = DPRAM + 0x80 + 8 * usize::from(endpoint) + if to_host { 0 } else { 4 };
    let data = match (endpoint, to_host) {
        (0, _) => 0x100, // the controller's choice, for both directions
        (TEXT, true) => 0x180,
        (TEXT, false) => 0x1c0,
        _ => 0x200, // the notifications: never sent
    };
    (DPRAM + data, control)
}

/// Gives a buffer to the controller, which runs on a clock of its own: it
/// must see the word before the bit that lets it act on it, three of its
/// cycles (ten of clk_sys) earlier.
fn hand_over(control: usize, word: u32) {
    write(control, word);
    for _ in 0..12 {
        read(control);
    }
    write(control, word | AVAILABLE);
}

struct Registers;

impl Controller for Registers {
    fn send(&mut self, endpoint: u8, packet: &[u8], odd: bool) {
        let (data, control) = buffer(endpoint, true);
        for (at, bytes) in packet.chunks(4).enumerate() {
            let mut word = [0; 4];
            word[..bytes.len()].copy_from_slice(bytes);
            write(data + 4 * at, u32::from_le_bytes(word));
        }
        hand_over(control, FULL | if odd { DATA1 } else { 0 } | packet.len() as u32);
    }

    fn receive(&mut self, endpoint: u8, odd: bool) {
        let (_, control) = buffer(endpoint, false);
        hand_over(control, if odd { DATA1 } else { 0 } | PACKET as u32);
    }

    fn refuse(&mut self) {
        write(EP_STALL_ARM, 0b11);
        write(buffer(0, true).1, STALL);
        write(buffer(0, false).1, STALL);
    }

    fn set_address(&mut self, address: u8) {
        write(ADDR_ENDP, address.into());
    }
}

struct Usb {
    cdc: Cdc,
    /// The host has the port open and does not take what is written (its
    /// terminal is paused, the cable is out): nobody waits for it.
    stuck: bool,
}

impl Usb {
    /// What happened on the bus since the last look.
    fn service(&mut self) {
        let what = read(INTS);
        if what & INT_BUS_RESET != 0 {
            write(SIE_STATUS, 1 << 19);
            write(BUFF_STATUS, read(BUFF_STATUS));
            write(ADDR_ENDP, 0);
            self.cdc.reset();
        } else if what & INT_BUFF_STATUS != 0 {
            // Two bits an endpoint: to the host, from the host.
            let done = read(BUFF_STATUS);
            write(BUFF_STATUS, done);
            for endpoint in [0, TEXT] {
                if done >> (2 * endpoint) & 1 != 0 {
                    self.stuck &= endpoint != TEXT;
                    self.cdc.sent(endpoint, &mut Registers);
                }
                if done >> (2 * endpoint + 1) & 1 != 0 {
                    let (data, control) = buffer(endpoint, false);
                    let mut packet = [0; PACKET];
                    for (at, word) in packet.chunks_mut(4).enumerate() {
                        word.copy_from_slice(&read(data + 4 * at).to_le_bytes());
                    }
                    let len = (read(control) as usize & 0x3ff).min(PACKET);
                    self.cdc.received(endpoint, &packet[..len], &mut Registers);
                }
            }
        }
        // After the buffers: they belong to the request before this one.
        if what & INT_SETUP_REQ != 0 {
            write(SIE_STATUS, 1 << 17);
            write(buffer(0, true).1, 0);
            write(buffer(0, false).1, 0);
            let (low, high) = (read(DPRAM), read(DPRAM + 4));
            let setup = (u64::from(high) << 32 | u64::from(low)).to_le_bytes();
            self.cdc.setup(setup, &mut Registers);
        }
    }
}

struct Shared(UnsafeCell<Usb>);

// SAFETY: `with` alone reaches it, one user at a time.
unsafe impl Sync for Shared {}

static USB: Shared = Shared(UnsafeCell::new(Usb { cdc: Cdc::new(), stuck: false }));
/// Set while the controller runs and nobody is in `with`.
static FREE: AtomicBool = AtomicBool::new(false);

/// None: the port is not running, or this is the report of a fault that
/// happened in here.
fn with<R>(f: impl FnOnce(&mut Usb) -> R) -> Option<R> {
    let _masked = Masked::new();
    if !FREE.load(Relaxed) {
        return None;
    }
    FREE.store(false, Relaxed);
    // SAFETY: the only reference: interrupts are masked, and FREE keeps out
    // a fault's handler, which that does not stop.
    let result = f(unsafe { &mut *USB.0.get() });
    FREE.store(true, Relaxed);
    Some(result)
}

extern "C" fn handler() {
    with(Usb::service);
}

/// Connects to the bus; clk_usb runs at 48 MHz and the controller is out
/// of reset. The host takes it from here, by the interrupt.
pub fn start() {
    for word in (0..0x1000).step_by(4) {
        write(DPRAM + word, 0);
    }
    write(USB_MUXING, 1 << 3 | 1); // the controller on the chip's own PHY
    write(USB_PWR, 1 << 3 | 1 << 2); // the bus has power: the board has
    write(MAIN_CTRL, 1); // a device, on; the PHY no longer isolated
    write(SIE_CTRL, 1 << 29); // BUFF_STATUS for endpoint 0
    // Endpoints 1 and 2: enabled, BUFF_STATUS for every buffer, the type
    // (interrupt 3, bulk 2) and the place of the buffer.
    let enable = |endpoint: u8, to_host: bool, kind: u32| {
        let (data, _) = buffer(endpoint, to_host);
        let at = DPRAM + 8 * usize::from(endpoint) + if to_host { 0 } else { 4 };
        write(at, 1 << 31 | 1 << 29 | kind << 26 | (data - DPRAM) as u32);
    };
    enable(1, true, 3);
    enable(TEXT, true, 2);
    enable(TEXT, false, 2);
    write(INTE, INT_BUFF_STATUS | INT_BUS_RESET | INT_SETUP_REQ);
    // Below the faults, so that one in the handler still gets its own.
    const NVIC_IPR: usize = 0xe000_e400;
    let (register, shift) = (NVIC_IPR + IRQ / 4 * 4, IRQ % 4 * 8);
    write(register, read(register) & !(0xff << shift) | 0x80 << shift);
    FREE.store(true, Relaxed);
    write(super::NVIC_ISER0, 1 << IRQ);
    write(SIE_CTRL + SET, 1 << 16); // the pull-up: a device is here
}

/// The controller's 48 MHz from PLL_USB: 12 MHz * 100 / 5 / 5, or with a
/// monitor a third of clk_sys's, which has it already.
pub fn clock() -> Result<(), &'static str> {
    const CLK_USB_CTRL: usize = super::CLOCKS + 0x60;
    const CLK_USB_DIV: usize = super::CLOCKS + 0x64;
    let divider = if cfg!(feature = "dvi") {
        const { assert!(!cfg!(feature = "dvi") || super::CLOCK == 3 * 48_000_000) };
        3
    } else {
        super::pll(super::PLL_USB, super::RESET_PLL_USB, 100, 5, 5)?;
        1
    };
    super::stop(CLK_USB_CTRL);
    write(CLK_USB_DIV, divider << 16);
    write(CLK_USB_CTRL, 1 << 11); // on, from PLL_USB
    Ok(())
}

/// Whether a terminal takes the byte. If none does and it is to `keep`, it
/// waits for one that comes later, as far as there is room.
pub fn write_byte(byte: u8, keep: bool) -> bool {
    for _ in 0..PATIENCE {
        let done = with(|usb| {
            if usb.stuck || !usb.cdc.open() {
                if keep {
                    usb.cdc.keep(byte);
                }
                return Some(false);
            }
            if usb.cdc.write(byte, &mut Registers) {
                return Some(true);
            }
            usb.service();
            None
        });
        match done {
            None => return false,
            Some(Some(taken)) => return taken,
            Some(None) => {} // no room yet
        }
    }
    with(|usb| {
        usb.stuck = true;
        if keep {
            usb.cdc.keep(byte);
        }
    });
    false
}

/// A byte from the terminal. Outer None: no terminal is there.
pub fn read_byte() -> Option<Option<u8>> {
    with(|usb| usb.cdc.open().then(|| usb.cdc.read(&mut Registers)))?
}

/// The host has taken all that was written, or takes no more.
pub fn flush() {
    let done = || {
        with(|usb| {
            usb.service();
            usb.stuck || !usb.cdc.open() || usb.cdc.flushed()
        })
    };
    if (0..PATIENCE).all(|_| done() == Some(false)) {
        with(|usb| usb.stuck = true);
    }
}

/// A terminal is there.
pub fn open() -> bool {
    with(|usb| usb.cdc.open()) == Some(true)
}

/// A terminal has opened the port since `forget_opened`.
pub fn opened() -> bool {
    with(|usb| usb.cdc.opened()) == Some(true)
}

#[cfg(feature = "demo")]
pub fn forget_opened() {
    with(|usb| usb.cdc.forget_opened());
}

/// Something was typed that nobody has read.
pub fn typed() -> bool {
    with(|usb| usb.cdc.typed()) == Some(true)
}

pub fn poll() {
    with(Usb::service);
}
