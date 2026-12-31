//! The monitor on GP12 to GP19 (Adafruit's DVI Sock): HSTX sends what
//! `dvi` has for each line. Two DMA channels feed it, each a line and then
//! the other one; the second processor does nothing but set the channel
//! that has just finished to the line after next, and draw that line. It
//! runs from RAM (micro/rp2350/hot.ld) and takes no interrupts, so the
//! programs' processor and the flash do not hold it up.
//!
//! With the feature `graphics` a program's picture can take the text's
//! place, from the start of a frame on. Its tiles are in pages the kernel
//! has given from the page pool's end (`give`); they are the kernel's again
//! only when the second processor no longer shows a picture (`take_back`).
//!
//! The kernel writes `TEXT` and never waits for the monitor. What the
//! second processor sees go wrong it counts, and the log has it (`state`).

use super::{CLEAR, IO_BANK0, PADS_BANK0, restart, wait};
use crate::board::{Handler, Vector, read, write};
use core::arch::asm;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed, Ordering::SeqCst, fence};
use gala_micro::dvi::{self, Line, Send};
#[cfg(feature = "graphics")]
use gala_micro::mem::PAGE;
use gala_micro::vt::{REPORT, Screen};

/// The text on the monitor.
pub static TEXT: Screen = Screen::new();

const HSTX_CTRL: usize = 0x400c_0000;
const HSTX_FIFO: usize = 0x5060_0004;
const BUS_PRIORITY: usize = 0x4006_8000;
const DMA: usize = 0x5000_0000;
/// Each channel's end, whether it interrupts or not; a 1 takes it back.
const DMA_ENDED: usize = DMA + 0x400;
const DMA_TRIGGER: usize = DMA + 0x450;
const DMA_ABORT: usize = DMA + 0x464;
const SIO_FIFO_ST: usize = 0xd000_0050;
const SIO_FIFO_WR: usize = 0xd000_0054;
const SIO_FIFO_RD: usize = 0xd000_0058;

const RESET_BUSCTRL: u32 = 1 << 1;
const RESET_DMA: u32 = 1 << 2;
const RESET_HSTX: u32 = 1 << 3;

/// Of a channel: on, before others, words, from successive addresses, when
/// HSTX has room (request 52), and then the other channel.
const fn control(other: u32) -> u32 {
    1 | 1 << 1 | 2 << 2 | 1 << 4 | other << 13 | 52 << 17
}

const fn channel(n: usize) -> usize {
    DMA + 0x40 * n
}

static LINES: [Line; 2] = [dvi::line(), dvi::line()];

/// Frames sent.
static FRAMES: AtomicU32 = AtomicU32::new(0);
/// Lines shown before they were drawn whole.
static LATE: AtomicU32 = AtomicU32::new(0);
/// Times HSTX had nothing to send, and the picture began again.
static BROKEN: AtomicU32 = AtomicU32::new(0);
/// The exception that ended the second processor.
static FAULT: AtomicU32 = AtomicU32::new(0);

/// Pages of the pool that hold tiles, the pool's last one first, and where
/// the pool ends.
#[cfg(feature = "graphics")]
static TILES: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
/// The frame on the monitor is a program's picture.
#[cfg(feature = "graphics")]
static SHOWS: AtomicU32 = AtomicU32::new(0);

/// The page is the picture's: no other is between it and the last one, or
/// the pool's end.
#[cfg(feature = "graphics")]
pub fn give(page: usize) -> bool {
    let [count, end] = &TILES;
    let n = count.load(Relaxed);
    if n == 0 {
        end.store((page + PAGE) as u32, Relaxed);
    }
    if page + PAGE * (n as usize + 1) != end.load(Relaxed) as usize || !page.is_multiple_of(4) {
        return false;
    }
    count.store(n + 1, SeqCst);
    true
}

/// The longest a line has taken to draw, in cycles of clk_sys: a line lasts
/// 4571.
#[cfg(feature = "graphics")]
static LONGEST: AtomicU32 = AtomicU32::new(0);
/// The second processor's own SysTick: each has one.
#[cfg(feature = "graphics")]
const SYSTICK: usize = 0xe000_e010;

#[cfg(feature = "graphics")]
pub fn longest() -> u32 {
    LONGEST.load(Relaxed)
}

/// The picture is over (`Screen::show_picture`): when this comes back, the
/// second processor has begun a frame of text, or has ended.
#[cfg(feature = "graphics")]
pub fn take_back() {
    fence(SeqCst);
    while SHOWS.load(SeqCst) != 0 && FAULT.load(Relaxed) == 0 {
        core::hint::spin_loop();
    }
    TILES[0].store(0, SeqCst);
}

/// The tiles' pages as they are now, for `dvi::draw_picture`.
#[cfg(feature = "graphics")]
#[inline(always)]
fn tiles() -> &'static [AtomicU32] {
    let [count, end] = &TILES;
    let len = count.load(SeqCst) as usize * PAGE;
    if len == 0 {
        return &[];
    }
    let start = end.load(Relaxed) as usize - len;
    // SAFETY: the pages `give` was given, one after another and aligned;
    // the kernel's side has them as atomic words too (`Board::tiles`), until
    // `take_back` has seen that no frame uses them.
    unsafe { core::slice::from_raw_parts(start as *const AtomicU32, len / 4) }
}

/// What the frame that begins now shows, said to `take_back` first.
#[inline(always)]
fn picture() -> bool {
    #[cfg(feature = "graphics")]
    {
        // Said before it is looked at: `take_back` waits for one frame too
        // many rather than for none.
        SHOWS.store(1, SeqCst);
        let on = TEXT.has_picture();
        SHOWS.store(on.into(), SeqCst);
        on
    }
    #[cfg(not(feature = "graphics"))]
    false
}

/// Starts the picture. clk_hstx runs by now (`super::clocks`).
pub fn start() -> Result<(), &'static str> {
    if !restart(RESET_BUSCTRL | RESET_DMA | RESET_HSTX) {
        return Err("HSTX or the DMA stayed in reset");
    }
    write(HSTX_CTRL + 0x24, dvi::EXPAND_SHIFT);
    write(HSTX_CTRL + 0x28, dvi::EXPAND_TMDS);
    for (n, &bit) in dvi::BITS.iter().enumerate() {
        write(HSTX_CTRL + 0x04 + 4 * n, bit);
    }
    for pin in 12..20 {
        let pad = PADS_BANK0 + 4 + 4 * pin;
        write(IO_BANK0 + 8 * pin + 4, 0); // function 0: HSTX
        write(pad + CLEAR, 1 << 8 | 1 << 7); // not isolated, output enabled
    }
    // The DMA and the second processor before the first: a line that is
    // late is seen.
    write(BUS_PRIORITY, 1 << 12 | 1 << 8 | 1 << 4);
    launch()
}

/// What the picture has come to, for the log: frames, late lines, frames
/// lost, and the exception that ended it.
pub fn state() -> [u32; 4] {
    [&FRAMES, &LATE, &BROKEN, &FAULT].map(|n| n.load(Relaxed))
}

/// The report of a kernel that has failed.
pub fn report(byte: u8) {
    static PLACE: AtomicU32 = AtomicU32::new(REPORT);
    TEXT.report(&PLACE, byte);
}

// --- The second processor ---------------------------------------------------

#[repr(C, align(8))]
struct Stack(UnsafeCell<[u32; 128]>);

// SAFETY: only the second processor uses it, as its stack.
unsafe impl Sync for Stack {}

static STACK: Stack = Stack(UnsafeCell::new([0; 128]));

/// It takes no interrupts, only faults (Armv8-M ARM, B3.30; VTOR has seven
/// bits of zeros).
#[repr(C, align(128))]
struct Vectors([Vector; 16]);

// SAFETY: a constant table that only the processor reads.
unsafe impl Sync for Vectors {}

static VECTORS: Vectors = Vectors([const { Vector { code: failed } }; 16]);

/// The handshake of the RP2350's datasheet, "Launching code on processor
/// core 1" (pico-sdk's `multicore_launch_core1_raw`): the boot ROM there
/// echoes each word, and jumps after the last.
fn launch() -> Result<(), &'static str> {
    let stack = STACK.0.get() as u32;
    let entry: Handler = second;
    let words = [0, 0, 1, &raw const VECTORS as u32, stack + 512, entry as usize as u32];
    'again: for _ in 0..10 {
        for word in words {
            if word == 0 {
                // What it said before, if anything.
                while read(SIO_FIFO_ST) & 1 != 0 {
                    read(SIO_FIFO_RD);
                }
                wake();
            }
            if !wait(SIO_FIFO_ST, 1 << 1, 1 << 1) {
                return Err("the second processor takes nothing");
            }
            write(SIO_FIFO_WR, word);
            wake();
            if !wait(SIO_FIFO_ST, 1, 1) {
                return Err("the second processor does not answer");
            }
            if read(SIO_FIFO_RD) != word {
                continue 'again;
            }
        }
        return Ok(());
    }
    Err("the second processor answers wrongly")
}

fn wake() {
    // SAFETY: an event for the other processor; it touches no memory of
    // this one's.
    unsafe { asm!("dsb", "sev") };
}

/// Where it starts, on `STACK`.
unsafe extern "C" fn second() {
    // SAFETY: its own stack's end, below which nothing is its own.
    unsafe { asm!("msr msplim, {}", in(reg) STACK.0.get()) };
    scan()
}

/// Its faults: the first processor says so.
unsafe extern "C" fn failed() {
    let exception: u32;
    // SAFETY: reads a register.
    unsafe { asm!("mrs {}, ipsr", out(reg) exception, options(nomem, nostack)) };
    FAULT.store(exception, Relaxed);
    loop {
        // SAFETY: a hint.
        unsafe { asm!("wfe") };
    }
}

/// Sends frame after frame. Nothing here may be in flash: a function it
/// calls, a table, a constant (`cargo xtask micro-demo` looks at the
/// place of this and of `dvi`'s).
#[inline(never)]
fn scan() -> ! {
    #[cfg(feature = "graphics")]
    {
        write(SYSTICK + 4, 0xff_ffff);
        write(SYSTICK + 8, 0);
        write(SYSTICK, 0b101); // on, by the processor's clock, no interrupt
    }
    loop {
        // From the start of a frame: two lines waiting, then HSTX on.
        // Both channels off first: a stop could else start its successor
        // (the RP2350's erratum E5).
        write(channel(0) + 0x10, 0);
        write(channel(1) + 0x10, 0);
        write(DMA_ABORT, 0b11);
        while read(DMA_ABORT) != 0 {}
        write(HSTX_CTRL, 0);
        let mut line = 0;
        let mut shown = picture();
        for n in 0..2 {
            write(channel(n) + 0x04, HSTX_FIFO as u32);
            set(n, line, shown);
            // The alias that does not start it.
            write(channel(n) + 0x10, control(1 - n as u32));
            line += 1;
        }
        write(DMA_ENDED, 0b11);
        write(HSTX_CTRL, dvi::CSR);
        fence(SeqCst);
        write(DMA_TRIGGER, 1);

        let mut n = 0;
        let mut late = false;
        loop {
            let other = 1 << (1 - n);
            while read(DMA_ENDED) & 1 << n == 0 {}
            write(DMA_ENDED, 1 << n);
            set(n, line, shown);
            if read(DMA_ENDED) & other != 0 {
                // The other one has ended too, and this one may have begun
                // with its last line: the frame is lost.
                BROKEN.store(BROKEN.load(Relaxed) + 1, Relaxed);
                break;
            }
            // After a late line the next one is what its buffer has: time
            // is made up before the monitor can lose the picture.
            let what = dvi::send(line, shown);
            if !core::mem::take(&mut late) && !matches!(what, Send::Same(_)) {
                #[cfg(feature = "graphics")]
                let begun = read(SYSTICK + 8);
                match what {
                    Send::Text(y) => {
                        let blink = FRAMES.load(Relaxed) & 32 == 0;
                        dvi::draw(&TEXT, y, blink, &LINES[n]);
                    }
                    #[cfg(feature = "graphics")]
                    Send::Picture(y) => dvi::draw_picture(&TEXT, y, &LINES[n], tiles()),
                    _ => {}
                }
                #[cfg(feature = "graphics")]
                {
                    // It counts down, 24 bits.
                    let took = begun.wrapping_sub(read(SYSTICK + 8)) & 0xff_ffff;
                    if took > LONGEST.load(Relaxed) {
                        LONGEST.store(took, Relaxed);
                    }
                }
                if read(DMA_ENDED) & other != 0 {
                    late = true;
                    LATE.store(LATE.load(Relaxed) + 1, Relaxed);
                }
            }
            line += 1;
            if line == dvi::LINES {
                line = 0;
                shown = picture();
                FRAMES.store(FRAMES.load(Relaxed).wrapping_add(1), Relaxed);
            }
            n = 1 - n;
        }
    }
}

/// The channel's next line; it starts when the other one ends.
#[inline(always)]
fn set(n: usize, line: usize, picture: bool) {
    let words: &[AtomicU32] = match dvi::send(line, picture) {
        Send::Same(words) => words,
        _ => &LINES[n & 1],
    };
    write(channel(n), words.as_ptr() as u32);
    write(channel(n) + 0x08, words.len() as u32);
}
