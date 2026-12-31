//! A monitor's picture for the RP2350's HSTX: 640 by 480 at 60 Hz, 80 by 25
//! characters of `vt::Screen` in the middle, drawn line by line while they
//! are sent. There is no picture in memory: two lines of it are.
//!
//! Only values here: what the registers get, what HSTX's command expander
//! reads for each line, and a line's pixels. The board feeds them to it.
//!
//! Sources: VESA's DMT for 640x480 at 60 Hz (the porches and pulses, both
//! syncs negative), DVI 1.0 (which control symbol a lane sends in blanking,
//! lane 0 blue with the syncs in it), pico-sdk's register descriptions, and
//! pico-examples' dvi_out_hstx_encoder (BSD-3-Clause, THIRD_PARTY.md),
//! whose commands and register values these are but for the pixels' format
//! and the borders.

use crate::COLUMNS;
use crate::font;
use crate::picture::{self, GLYPH, Picture, SOLID};
use crate::vt::{self, Screen};
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

pub const WIDTH: usize = 640;
pub const HEIGHT: usize = 480;
pub const H_FRONT: u32 = 16;
pub const H_SYNC: u32 = 96;
pub const H_BACK: u32 = 48;
pub const V_FRONT: usize = 10;
pub const V_SYNC: usize = 2;
pub const V_BACK: usize = 33;
/// Lines of a frame.
pub const LINES: usize = V_FRONT + V_SYNC + V_BACK + HEIGHT;
/// clk_hstx: 25.2 million pixels a second, ten bits each, two bits a cycle.
/// The mode's 25.175 is within the half percent it allows.
pub const CLOCK: u32 = 126_000_000;

/// The text's rows of pixels, its title bar's (`title`) before them, and the border above (and below) them.
const TEXT: usize = (vt::TITLE + vt::HEIGHT) * font::HEIGHT;
pub const BORDER: usize = (HEIGHT - TEXT) / 2;

// The TMDS control symbols on the three lanes, lane 0 in the lowest ten
// bits: it carries vsync (bit 1) and hsync (bit 0), the others zeros.
const CONTROL: [u32; 4] = [0x354, 0x0ab, 0x154, 0x2ab];
const fn sync(vsync: bool, hsync: bool) -> u32 {
    // A pulse is low.
    let lane = CONTROL[(!vsync as usize) << 1 | !hsync as usize];
    lane | CONTROL[0] << 10 | CONTROL[0] << 20
}

// Commands of the expander: the number of symbols is in the low 12 bits.
const RAW_REPEAT: u32 = 1 << 12;
const TMDS: u32 = 2 << 12;
const TMDS_REPEAT: u32 = 3 << 12;
const NOP: u32 = 0xf << 12;

/// HSTX's CSR: enabled with its expander, ten bits in five cycles of two,
/// and a clock of that period.
pub const CSR: u32 = 5 << 28 | 5 << 16 | 2 << 8 | 1 << 1 | 1;
/// EXPAND_SHIFT: a word is two pixels of 16 bits, or one control word.
pub const EXPAND_SHIFT: u32 = 2 << 24 | 16 << 16 | 1 << 8;
/// EXPAND_TMDS: four bits a lane, red (lane 2) from bit 8 of the pixel,
/// green from bit 4 and blue from bit 0, each turned right to be bits 7
/// to 4 of what is encoded.
pub const EXPAND_TMDS: u32 = lane(2, 4) | lane(1, 0) | lane(0, 28);
const fn lane(n: u32, turn: u32) -> u32 {
    (3 << 5 | turn) << (8 * n)
}

/// BIT0 to BIT7, for GP12 to GP19 as the DVI Sock has them: lane 0, the
/// clock, lane 2, lane 1, the positive wire of each on the even pin.
pub const BITS: [u32; 8] = {
    const CLK: u32 = 1 << 17;
    const INVERTED: u32 = 1 << 16;
    const fn data(lane: u32) -> u32 {
        // The first bit of each cycle and the second.
        let bit = lane * 10;
        bit | (bit + 1) << 8
    }
    let pairs = [data(0), CLK, data(2), data(1)];
    let mut bits = [0; 8];
    let mut n = 0;
    while n < 8 {
        bits[n] = pairs[n / 2] | if n % 2 == 1 { INVERTED } else { 0 };
        n += 1;
    }
    bits
};

/// What the expander reads for a line of the picture before its pixels.
pub const HEAD: usize = 9;
/// And with them.
pub const WORDS: usize = HEAD + WIDTH / 2;
/// A line of the picture, ready to be sent.
pub type Line = [AtomicU32; WORDS];

/// HSTX's FIFO in words. A DMA channel is done with its line when the last
/// word is in there: when the ninth from the end has been taken out.
const FIFO: usize = 8;
/// The pixels that a line's last eight words stand for: those of a text
/// line, two in each. Every other line keeps its last 16 pixels in commands
/// of their own (`tail`), so that channels finish a line's time apart. (A
/// line in one command to its end would be done as soon as it begins, right
/// after the one before, and the channel would not be set in time.)
pub const TAIL: u32 = 2 * FIFO as u32;
/// Commands of the last pixels, two words each: more than the FIFO has.
const TAILS: [u32; 5] = [4, 3, 3, 3, 3];

/// A line without text: its words, all of `kind` and `data` after `first`.
const fn tail<const N: usize>(first: &[u32], kind: u32, long: u32, data: u32) -> [AtomicU32; N] {
    let mut line = [const { AtomicU32::new(0) }; N];
    let mut n = 0;
    while n < first.len() {
        line[n] = AtomicU32::new(first[n]);
        n += 1;
    }
    assert!(N == first.len() + 2 + 2 * TAILS.len());
    line[n] = AtomicU32::new(kind | (long - TAIL));
    line[n + 1] = AtomicU32::new(data);
    let mut k = 0;
    while k < TAILS.len() {
        line[n + 2 + 2 * k] = AtomicU32::new(kind | TAILS[k]);
        line[n + 3 + 2 * k] = AtomicU32::new(data);
        k += 1;
    }
    line
}

const fn blanking(vsync: bool) -> [AtomicU32; 16] {
    let first = [RAW_REPEAT | H_FRONT, sync(vsync, false), RAW_REPEAT | H_SYNC, sync(vsync, true)];
    tail(&first, RAW_REPEAT, H_BACK + WIDTH as u32, sync(vsync, false))
}

const fn head() -> [u32; HEAD] {
    [
        RAW_REPEAT | H_FRONT,
        sync(false, false),
        NOP,
        RAW_REPEAT | H_SYNC,
        sync(false, true),
        NOP,
        RAW_REPEAT | H_BACK,
        sync(false, false),
        TMDS | WIDTH as u32,
    ]
}

/// The lines that are always the same, in RAM like all that is sent:
/// nothing here waits for the flash.
static VSYNC: [AtomicU32; 16] = blanking(true);
static NO_VSYNC: [AtomicU32; 16] = blanking(false);
static BLACK: [AtomicU32; HEAD - 1 + 12] = {
    let (first, _) = HEAD_WORDS.split_at(HEAD - 1);
    tail(first, TMDS_REPEAT, WIDTH as u32, 0)
};
const HEAD_WORDS: [u32; HEAD] = head();

/// A line of text with nothing drawn yet.
pub const fn line() -> Line {
    let mut line = [const { AtomicU32::new(0) }; WORDS];
    let mut n = 0;
    while n < HEAD {
        line[n] = AtomicU32::new(HEAD_WORDS[n]);
        n += 1;
    }
    line
}

/// What is sent for a line of the frame.
#[derive(Clone, Copy)]
pub enum Send {
    Same(&'static [AtomicU32]),
    /// This row of the text's pixels, for `draw`.
    Text(usize),
    /// This row of a program's picture, for `draw_picture`.
    Picture(usize),
}

/// The frame begins with the front porch. `picture`: a program's is shown,
/// which has no border.
#[inline(always)]
pub fn send(line: usize, picture: bool) -> Send {
    const SYNC: usize = V_FRONT + V_SYNC;
    const FIRST: usize = SYNC + V_BACK + BORDER;
    if line < V_FRONT {
        Send::Same(&NO_VSYNC)
    } else if line < SYNC {
        Send::Same(&VSYNC)
    } else if line < SYNC + V_BACK {
        Send::Same(&NO_VSYNC)
    } else if picture {
        Send::Picture(line - (SYNC + V_BACK))
    } else {
        match line.wrapping_sub(FIRST) {
            y if y < TEXT => Send::Text(y),
            _ => Send::Same(&BLACK),
        }
    }
}

/// The line of a cell that underlines it.
const UNDERLINE: usize = font::HEIGHT - 2;

/// Two pixels as a mask, by their two bits: the left one is the lower half
/// of a word. In RAM, as the font is.
static PAIRS: [AtomicU32; 4] = [
    AtomicU32::new(0),
    AtomicU32::new(0xffff_0000),
    AtomicU32::new(0x0000_ffff),
    AtomicU32::new(0xffff_ffff),
];

/// Draws a row of the text's pixels behind the line's head. The second
/// processor runs it from RAM (micro/rp2350/hot.ld), once for each line of
/// 31.7 us, 4571 cycles of clk_sys, so it calls nothing and has no
/// constants in flash. Underlines, in one line of 16, and the cursor stay
/// out of the loop that the other lines take.
#[inline(never)]
pub fn draw(screen: &Screen, y: usize, cursor_on: bool, line: &Line) {
    let Some((cells, unders, cursor)) = screen.line(y / font::HEIGHT) else { return };
    let y = y % font::HEIGHT;
    let Some(font) = font::ROWS.get(y) else { return };
    let (words, _) = line.split_at(HEAD).1.as_chunks::<4>();
    let glyph = |cell: u32| u32::from(font[cell as usize & 0xff].load(Relaxed));
    if y == UNDERLINE {
        for ((cells, words), under) in cells.chunks(32).zip(words.chunks(32)).zip(unders) {
            let mut under = under.load(Relaxed);
            for (cell, words) in cells.iter().zip(words) {
                let cell = cell.load(Relaxed);
                paint(cell, glyph(cell) | 0u32.wrapping_sub(under & 1), words);
                under >>= 1;
            }
        }
    } else {
        for (cell, words) in cells.iter().zip(words) {
            let cell = cell.load(Relaxed);
            paint(cell, glyph(cell), words);
        }
    }
    if cursor_on && let (Some(cell), Some(words)) = (cells.get(cursor), words.get(cursor)) {
        let cell = cell.load(Relaxed);
        let under = unders.get(cursor / 32).map_or(0, |w| w.load(Relaxed) >> (cursor % 32) & 1);
        let line = if y == UNDERLINE { 0u32.wrapping_sub(under) } else { 0 };
        paint(cell, !(glyph(cell) | line), words);
    }
    const { assert!(COLUMNS * font::WIDTH == WIDTH) };
}

/// Four pixels as masks, by their four bits.
static FOURS: [[AtomicU32; 2]; 16] = {
    let mut all = [const { [const { AtomicU32::new(0) }; 2] }; 16];
    const fn two(bits: usize) -> u32 {
        ((bits as u32 >> 1) * 0xffff) | ((bits as u32 & 1) * 0xffff_0000)
    }
    let mut n = 0;
    while n < 16 {
        all[n] = [AtomicU32::new(two(n >> 2)), AtomicU32::new(two(n & 3))];
        n += 1;
    }
    all
};

/// Draws a row of a program's picture behind the line's head, as `draw`
/// does the text's and under the same rules: a line of 80 glyphs, the
/// dearest, has to be done in 4571 cycles, 57 for each. `tiles` are the
/// pages of tiles as they are in memory, the last tile first.
#[inline(never)]
pub fn draw_picture(screen: &Screen, y: usize, line: &Line, tiles: &[AtomicU32]) {
    let Some(p) = Picture::of(screen) else { return };
    let row = y / font::HEIGHT * (picture::COLUMNS / 2);
    let y_in = y % font::HEIGHT;
    let Some(map) = p.map.get(row..).and_then(|m| m.first_chunk::<{ picture::COLUMNS / 2 }>())
    else {
        return;
    };
    let Some(font) = font::ROWS.get(y_in) else { return };
    let words = line.split_at(HEAD).1.as_chunks::<4>().0.as_chunks::<2>().0;
    let first = tiles.len().wrapping_sub(picture::before_end(0)) + y_in;
    let draw = |entry: usize, [a, b, c, d]: &[AtomicU32; 4]| {
        let two = |n: u32| p.pairs[(n & 0xff) as usize].load(Relaxed);
        if entry & usize::from(GLYPH) != 0 {
            let at = entry >> 8 & 127;
            let back = p.colours[2 * at].load(Relaxed);
            let other = p.colours[2 * at + 1].load(Relaxed);
            let bits = usize::from(font[entry & 0xff].load(Relaxed));
            let [left, right] = &FOURS[bits >> 4];
            a.store(back ^ other & left.load(Relaxed), Relaxed);
            b.store(back ^ other & right.load(Relaxed), Relaxed);
            let [left, right] = &FOURS[bits & 15];
            c.store(back ^ other & left.load(Relaxed), Relaxed);
            d.store(back ^ other & right.load(Relaxed), Relaxed);
        } else if entry & usize::from(SOLID) != 0 {
            let two = two((entry & 15) as u32 * 0x11);
            a.store(two, Relaxed);
            b.store(two, Relaxed);
            c.store(two, Relaxed);
            d.store(two, Relaxed);
        } else {
            let row = tiles.get(first.wrapping_sub(16 * entry)).map_or(0, |w| w.load(Relaxed));
            a.store(two(row), Relaxed);
            b.store(two(row >> 8), Relaxed);
            c.store(two(row >> 16), Relaxed);
            d.store(two(row >> 24), Relaxed);
        }
    };
    for (two, [left, right]) in map.iter().zip(words) {
        let two = two.load(Relaxed) as usize;
        draw(two & 0xffff, left);
        draw(two >> 16 & 0xffff, right);
    }
    const { assert!(picture::COLUMNS * font::WIDTH == WIDTH) };
    let Some((x, rows)) = p.pointer(y) else { return };
    for n in 0..8 {
        if rows >> (7 - n) & 1 != 0
            && let Some(word) = line.get(HEAD + (x + n) / 2)
        {
            let shift = 16 * ((x + n) % 2);
            // White is 0xfff.
            let pixel = 0u32.wrapping_sub(rows >> (15 - n) & 1) & 0xfff;
            let rest = word.load(Relaxed) & !(0xffff << shift);
            word.store(rest | pixel << shift, Relaxed);
        }
    }
}

/// A cell's eight pixels by the lowest bits of `bits`.
#[inline(always)]
fn paint(cell: u32, bits: u32, [a, b, c, d]: &[AtomicU32; 4]) {
    let bg = (cell >> 20) * 0x1_0001;
    let fg = (cell >> 8 & 0xfff) * 0x1_0001;
    let other = bg ^ fg;
    let word = |pair: u32| bg ^ other & PAIRS[pair as usize & 3].load(Relaxed);
    a.store(word(bits >> 6), Relaxed);
    b.store(word(bits >> 4), Relaxed);
    c.store(word(bits >> 2), Relaxed);
    d.store(word(bits), Relaxed);
}
