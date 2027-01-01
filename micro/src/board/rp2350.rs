//! The RP2350 as it is on a Raspberry Pi Pico 2 or Pico 2 W: 520 KB of
//! SRAM, 4 MB of flash read in place, a 12 MHz crystal.
//!
//! The console is a serial port on the board's USB cable (`usb`) while a
//! terminal has it open, and otherwise UART0 at 115200 8N1: GP0 transmits
//! (the board's pin 1) and GP1 receives (pin 2), for a serial adapter of
//! 3.3 V. A terminal that opens the USB port late gets the last 2 KB.
//!
//! GP12 to GP19 are for a monitor (a DVI connector, `screen`), and are not
//! touched without the feature `dvi`.
//!
//! GP23, GP24, GP25 and GP29 are the Pico 2 W's radio (`cyw43`), and are not
//! touched without the feature `bluetooth`.
//!
//! clk_sys runs at 150 MHz, what the chip is specified for. With a monitor
//! it is 144 MHz: PLL_SYS makes the monitor's 126 MHz then, and PLL_USB
//! both the processors' clock and, a third of it, USB's 48 MHz.
//!
//! Addresses, fields and the order of the steps are the RP2350 datasheet's
//! and the pico-sdk's (THIRD_PARTY.md).

#[cfg(feature = "bluetooth")]
pub mod cyw43;
#[cfg(feature = "graphics")]
pub mod dcp;
mod flash;
#[cfg(feature = "dvi")]
pub mod screen;
mod usb;

pub use usb::INTERRUPT;
#[cfg(feature = "dvi")]
pub use usb::open;
#[cfg(feature = "demo")]
pub use usb::{forget_opened, opened};

use super::{Masked, read, wait_for_interrupt, write};

/// What the boot ROM looks for in the first 4 KB of the flash (datasheet
/// 5.9, "Metadata Block Details"): a block that says this is a secure Arm
/// program for the RP2350. It names no entry point and no vector table, so
/// the ROM takes the table at the start of the flash: it sets VTOR to it,
/// the stack pointer from its first word, and starts at its second.
#[used]
#[unsafe(link_section = ".boot_block")]
static IMAGE_DEF: [u32; 5] = [
    0xffff_ded3, // PICOBIN_BLOCK_MARKER_START
    // Item IMAGE_TYPE (0x42) of one word; flags: executable (1), secure
    // (2 << 4), Arm (0 << 8), RP2350 (1 << 12).
    0x1021_0142,
    // Item LAST (0xff): one word of items came before it.
    0x0000_01ff,
    0,           // the next block of the loop, relative to this one: itself
    0xab12_3579, // PICOBIN_BLOCK_MARKER_END
];

const CLOCKS: usize = 0x4001_0000;
const RESETS: usize = 0x4002_0000;
const IO_BANK0: usize = 0x4002_8000;
const PADS_BANK0: usize = 0x4003_8000;
const XOSC: usize = 0x4004_8000;
const PLL_SYS: usize = 0x4005_0000;
const PLL_USB: usize = 0x4005_8000;
const UART0: usize = 0x4007_0000;
const TIMER0: usize = 0x400b_0000;
const TICKS: usize = 0x4010_8000;

/// clk_sys, and clk_peri with it.
pub const CLOCK: u32 = if cfg!(feature = "dvi") { 144_000_000 } else { 150_000_000 };

/// Writes at these offsets from an APB register set or clear its bits.
const SET: usize = 0x2000;
const CLEAR: usize = 0x3000;

const CLK_REF_CTRL: usize = CLOCKS + 0x30;
const CLK_REF_DIV: usize = CLOCKS + 0x34;
const CLK_REF_SELECTED: usize = CLOCKS + 0x38;
const CLK_SYS_CTRL: usize = CLOCKS + 0x3c;
const CLK_SYS_DIV: usize = CLOCKS + 0x40;
const CLK_SYS_SELECTED: usize = CLOCKS + 0x44;
const CLK_PERI_CTRL: usize = CLOCKS + 0x48;
const CLK_PERI_DIV: usize = CLOCKS + 0x4c;
const CLK_SYS_RESUS_CTRL: usize = CLOCKS + 0x84;

const RESET_IO_BANK0: u32 = 1 << 6;
const RESET_PADS_BANK0: u32 = 1 << 9;
const RESET_PLL_SYS: u32 = 1 << 14;
const RESET_PLL_USB: u32 = 1 << 15;
const RESET_TIMER0: u32 = 1 << 23;
const RESET_UART0: u32 = 1 << 26;
const RESET_USBCTRL: u32 = 1 << 28;

const UART_DR: usize = UART0;
const UART_FR: usize = UART0 + 0x18;
const FR_BUSY: u32 = 1 << 3;
const FR_RXFE: u32 = 1 << 4;
const FR_TXFF: u32 = 1 << 5;

const TIMER_ALARM0: usize = TIMER0 + 0x10;
const TIMER_ARMED: usize = TIMER0 + 0x20;
const TIMER_RAWH: usize = TIMER0 + 0x24;
const TIMER_RAWL: usize = TIMER0 + 0x28;
const TIMER_INTR: usize = TIMER0 + 0x3c;
const TIMER_INTE: usize = TIMER0 + 0x40;
/// Interrupt 0 of the chip is TIMER0's alarm 0.
const NVIC_ISER0: usize = 0xe000_e100;
const NVIC_ICPR0: usize = 0xe000_e280;

/// How often a wait looks before it gives up: over 20 ms on the fastest
/// clock (at least three cycles a turn), where the slowest wait, the
/// crystal's start, is programmed to 6 ms.
const PATIENCE: u32 = 1_000_000;

/// Waits for bits of a register to be so: whether they came to be.
#[must_use]
fn wait(register: usize, mask: u32, value: u32) -> bool {
    (0..PATIENCE).any(|_| read(register) & mask == value)
}

/// Out of reset, starting from reset.
#[must_use]
fn restart(blocks: u32) -> bool {
    write(RESETS + SET, blocks);
    write(RESETS + CLEAR, blocks);
    wait(RESETS + 0x08, blocks, blocks)
}

pub fn init() {
    #[cfg(feature = "graphics")]
    dcp::start();
    let clock = clocks();
    // At the crystal's 12 MHz the boot ROM's way is as good.
    let flash = clock.and_then(|()| flash::start());
    // Every microsecond a tick for TIMER0, from the 12 MHz of clk_ref.
    write(TICKS + 0x1c, 12);
    write(TICKS + 0x18, 1);
    let out = restart(RESET_IO_BANK0 | RESET_PADS_BANK0 | RESET_TIMER0 | RESET_UART0);
    uart(if clock.is_ok() { CLOCK } else { 12_000_000 });
    // Alarm 0 may interrupt; `idle` alone sets it, with interrupts masked.
    write(TIMER_INTE, 1);
    write(NVIC_ISER0, 1);
    if let Err(why) = clock {
        say("micro: board: ");
        say(why);
        say("; going on at the crystal's 12 MHz\r\n");
    }
    if let (Ok(()), Err(why)) = (clock, flash) {
        say("micro: board: the flash stays slow: ");
        say(why);
        say("\r\n");
    }
    if !out {
        say("micro: board: a peripheral stayed in reset\r\n");
    }
    let port = clock.and_then(|()| usb::clock()).and_then(|()| {
        restart(RESET_USBCTRL).then(usb::start).ok_or("the USB controller stayed in reset")
    });
    if let Err(why) = port {
        say("micro: board: no console on USB: ");
        say(why);
        say("\r\n");
    }
    // Later than the USB port, whose clock it shares.
    #[cfg(feature = "dvi")]
    if let Err(why) = clock.and_then(|()| clock_hstx()).and_then(|()| screen::start()) {
        say("micro: board: no picture on the monitor: ");
        say(why);
        say("\r\n");
    }
}

/// clk_ref at 12 MHz from the crystal; clk_sys and clk_peri at `CLOCK`
/// from a PLL, or at clk_ref's if that fails.
fn clocks() -> Result<(), &'static str> {
    write(CLK_SYS_RESUS_CTRL, 0);
    // The crystal: 1 to 15 MHz, and 6 ms (in 256 cycles) to become stable.
    write(XOSC, 0xaa0);
    write(XOSC + 0x0c, 12_000 * 6 / 256 + 1);
    write(XOSC + SET, 0xfab << 12);
    let crystal = wait(XOSC + 0x04, 1 << 31, 1 << 31);

    // Off the PLLs before they are touched: clk_sys on clk_ref, clk_ref on
    // the ring oscillator.
    write(CLK_SYS_CTRL + CLEAR, 1);
    let mut moved = wait(CLK_SYS_SELECTED, 0b11, 0b01);
    write(CLK_REF_CTRL + CLEAR, 0b11);
    moved &= wait(CLK_REF_SELECTED, 0b1111, 0b0001);
    // clk_peri from clk_sys, whatever that is; its divider may change
    // only while it is stopped, which takes it a few of its cycles.
    stop(CLK_PERI_CTRL);
    write(CLK_PERI_DIV, 1 << 16);
    write(CLK_PERI_CTRL, 1 << 11);
    if !crystal {
        return Err("the crystal does not oscillate (the time and the baud rate are rough)");
    }
    write(CLK_REF_DIV, 1 << 16);
    write(CLK_REF_CTRL, 2);
    moved &= wait(CLK_REF_SELECTED, 0b1111, 0b0100);
    write(CLK_SYS_DIV, 1 << 16);
    // The auxiliary source, not selected yet: PLL_SYS, or PLL_USB.
    write(CLK_SYS_CTRL, if cfg!(feature = "dvi") { 1 << 5 } else { 0 });
    if !moved {
        return Err("a clock did not change its source");
    }

    if cfg!(feature = "dvi") {
        pll(PLL_USB, RESET_PLL_USB, 120, 5, 2)?;
    } else {
        pll(PLL_SYS, RESET_PLL_SYS, 125, 5, 2)?;
    }
    write(CLK_SYS_CTRL + SET, 1);
    if !wait(CLK_SYS_SELECTED, 0b11, 0b10) {
        write(CLK_SYS_CTRL + CLEAR, 1);
        return Err("clk_sys did not change to its PLL");
    }
    Ok(())
}

/// clk_hstx at `dvi::CLOCK`, all of PLL_SYS: 12 MHz * 126 / 6 / 2.
#[cfg(feature = "dvi")]
fn clock_hstx() -> Result<(), &'static str> {
    const CLK_HSTX_CTRL: usize = CLOCKS + 0x54;
    const CLK_HSTX_DIV: usize = CLOCKS + 0x58;
    const { assert!(gala_micro::dvi::CLOCK == 12_000_000 * 126 / 6 / 2) };
    pll(PLL_SYS, RESET_PLL_SYS, 126, 6, 2)?;
    stop(CLK_HSTX_CTRL);
    write(CLK_HSTX_DIV, 1 << 16);
    write(CLK_HSTX_CTRL, 1 << 5);
    write(CLK_HSTX_CTRL, 1 << 11 | 1 << 5);
    Ok(())
}

/// Stops a clock, whose divider or source may change only then. That takes
/// it a few of its cycles.
fn stop(control: usize) {
    write(control + CLEAR, 1 << 11);
    for _ in 0..100 {
        read(control);
    }
}

/// A PLL at 12 MHz * `times` / `by` / `then`.
fn pll(pll: usize, reset: u32, times: u32, by: u32, then: u32) -> Result<(), &'static str> {
    if !restart(reset) {
        return Err("a PLL stayed in reset");
    }
    write(pll, 1);
    write(pll + 0x08, times);
    write(pll + 0x04 + CLEAR, 1 << 5 | 1); // VCO and PLL on
    if !wait(pll, 1 << 31, 1 << 31) {
        return Err("a PLL does not lock");
    }
    write(pll + 0x0c, by << 16 | then << 12);
    write(pll + 0x04 + CLEAR, 1 << 3); // the dividers after it on
    Ok(())
}

/// UART0 at 115200 8N1 on GP0 and GP1.
fn uart(clk_peri: u32) {
    // The divider in 64ths: 16 samples a bit, rounded.
    let divider = (clk_peri * 4 + 115_200 / 2) / 115_200;
    write(UART0 + 0x24, divider >> 6);
    write(UART0 + 0x28, divider & 63);
    write(UART0 + 0x2c, 0b11 << 5 | 1 << 4); // 8 bits, FIFOs; takes the divider
    write(UART0 + 0x30, 1 << 9 | 1 << 8 | 1); // receive, transmit, on
    for pin in [0, 1] {
        let pad = PADS_BANK0 + 4 + 4 * pin;
        write(pad + SET, 1 << 6); // input enabled
        write(pad + CLEAR, 1 << 7); // output not disabled
        write(IO_BANK0 + 8 * pin + 4, 2); // function 2: UART0
        write(pad + CLEAR, 1 << 8); // no longer isolated
    }
}

fn say(text: &str) {
    text.bytes().for_each(write_byte);
}

pub fn write_byte(byte: u8) {
    if !usb::write_byte(byte, true) {
        write_uart(byte);
    }
}

/// The screen of the demonstration: only a terminal on USB, if one is
/// there.
#[cfg(feature = "demo")]
pub fn write_terminal(byte: u8) {
    usb::write_byte(byte, false);
}

/// The log of the demonstration, on UART0 alone. A line comes out whole,
/// with nothing of the screen's in between for whoever sees both.
#[cfg(feature = "demo")]
pub fn write_log(bytes: &[u8]) {
    usb::flush();
    bytes.iter().for_each(|&b| write_uart(b));
    let _ = wait(UART_FR, FR_BUSY, 0);
}

fn write_uart(byte: u8) {
    // A byte is 87 us on the line: a full FIFO has room soon, or the UART
    // is not running and the byte is lost.
    let _ = wait(UART_FR, FR_TXFF, 0);
    write(UART_DR, byte.into());
}

/// What was typed at the console, if anything was.
pub fn read_byte() -> Option<u8> {
    usb::read_byte().unwrap_or_else(|| (read(UART_FR) & FR_RXFE == 0).then(|| read(UART_DR) as u8))
}

/// GALA_MICRO_FAULT=echo: gives a typed line back before the programs run.
/// This shows that the console can be read.
pub fn echo() {
    say("micro: board: type a line\r\n");
    let mut line = [0; 80];
    let mut len = 0;
    while len < line.len() {
        match read_byte() {
            Some(b'\r' | b'\n') => break,
            Some(byte) => {
                line[len] = byte;
                len += 1;
            }
            None => idle(Some(now() + 10_000)),
        }
    }
    say("micro: board: it was \"");
    line[..len].iter().for_each(|&byte| write_byte(byte));
    say("\"\r\n");
}

fn microseconds() -> u64 {
    // The two halves are two reads: again if the upper one moved between.
    let mut high = read(TIMER_RAWH);
    loop {
        let low = read(TIMER_RAWL);
        let again = read(TIMER_RAWH);
        if again == high {
            return u64::from(high) << 32 | u64::from(low);
        }
        high = again;
    }
}

pub fn now() -> u64 {
    microseconds() * 10
}

/// Sleeps until then. The alarm compares the time's lower 32 bits for
/// equality: one set for a moment already past would come 71 minutes late,
/// hence the look at the clock after it is set. For a time further away
/// than that it comes early, which `Platform::idle` allows. Returns when
/// something is typed: on USB by its interrupt, or looking for it on UART0
/// a hundred times a second.
pub fn idle(until: Option<u64>) {
    // A masked interrupt ends the sleep all the same, and is taken back
    // here: nothing handles it.
    let _masked = Masked::new();
    // It came after the program looked, and its interrupt is over.
    if usb::typed() || cfg!(feature = "demo") && usb::opened() {
        return;
    }
    // Its call lasts until someone listens.
    #[cfg(feature = "bluetooth")]
    if cyw43::waits() {
        return;
    }
    #[cfg(feature = "bluetooth")]
    cyw43::wakes(true);
    sleep(until);
    #[cfg(feature = "bluetooth")]
    cyw43::wakes(false);
}

/// Until then, or an interrupt, all masked.
fn sleep(until: Option<u64>) {
    let until = if usb::open() {
        until
    } else {
        let soon = now() + 10 * 10_000;
        Some(until.map_or(soon, |u| u.min(soon)))
    };
    let Some(until) = until else { return wait_for_interrupt() };
    let until = until.div_ceil(10);
    write(TIMER_ALARM0, until as u32);
    if microseconds() < until {
        wait_for_interrupt();
    }
    write(TIMER_ARMED, 1);
    write(TIMER_INTR, 1);
    write(NVIC_ICPR0, 1);
}

/// The last line, once it has left the board; then only the USB port
/// lives, until the board is reset. `cargo xtask micro-test --rp2350` looks for it.
pub fn exit(ok: bool) -> ! {
    say(if ok {
        "micro: board: stopped, all well\r\n"
    } else {
        "micro: board: stopped, FAILED\r\n"
    });
    usb::flush();
    let _ = wait(UART_FR, FR_BUSY, 0);
    // A fault's handler ends here too, which the USB port's interrupt does
    // not reach: so it is asked, for a terminal that comes now.
    loop {
        usb::poll();
    }
}
