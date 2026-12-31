//! The monitor's picture while a program with a window runs: 80 by 30 tiles
//! of 8 by 16 pixels in 16 colours, no frame buffer.
//!
//! What a tile shows is an entry of 16 bits: one colour, a glyph of the
//! font, or 64 bytes of the program's page pool (`gfx` hands those out). The
//! entries and the tables that drawing a line needs take the place of the
//! terminal's text in `vt::Screen`, which nobody sees meanwhile: a window
//! costs no RAM of its own.
//!
//! The kernel writes, the monitor's side reads at any moment: every entry
//! is whole, and a change shows within a frame.

use crate::font;
use crate::vt::{self, Screen};
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

pub const COLUMNS: usize = 80;
/// The program's rows; the status bar has the one below.
pub const ROWS: usize = 29;
/// Pixels.
pub const WIDTH: usize = COLUMNS * 8;
pub const HEIGHT: usize = ROWS * 16;

/// An entry of one colour (its low four bits).
pub const SOLID: u16 = 1 << 14;
/// An entry of a glyph: its low eight bits, and above them seven for its
/// two colours, a place in `COLOURS`.
pub const GLYPH: u16 = 1 << 15;

/// The glyphs' pairs of colours.
pub const COLOURS: usize = 128;
pub const BLACK: u8 = 0;
pub const WHITE: u8 = 1;

const MAP: usize = COLUMNS * (ROWS + 1) / 2;
const POINTER: usize = MAP + 256 + 2 * COLOURS + COLOURS / 4;
/// No pointer.
const HIDDEN: u32 = u32::MAX;

/// The pointer's rows: its pixels from the left, and which are white.
const ARROW: [(u8, u8); 14] = [
    (0b1000_0000, 0),
    (0b1100_0000, 0),
    (0b1110_0000, 0b0100_0000),
    (0b1111_0000, 0b0110_0000),
    (0b1111_1000, 0b0111_0000),
    (0b1111_1100, 0b0111_1000),
    (0b1111_1110, 0b0111_1100),
    (0b1111_1111, 0b0111_1110),
    (0b1111_1111, 0b0111_1000),
    (0b1111_1100, 0b0110_1000),
    (0b1101_1110, 0b0000_1100),
    (0b1000_1110, 0b0000_0100),
    (0b0000_1111, 0b0000_0110),
    (0b0000_0111, 0),
];

/// The parts of a `Screen` that shows a picture.
pub struct Picture<'s> {
    /// Two entries a word, the left one in its lower half.
    pub map: &'s [AtomicU32; MAP],
    /// Two pixels of four bits as the line has them.
    pub pairs: &'s [AtomicU32; 256],
    /// A glyph's two colours as pixels, for a line's words to be made of:
    /// the background's, and what the others differ by.
    pub colours: &'s [AtomicU32; 2 * COLOURS],
    /// Their numbers, a byte for each two: the background's above.
    numbers: &'s [AtomicU32; COLOURS / 4],
    pointer: &'s [AtomicU32],
}

impl<'s> Picture<'s> {
    #[inline(always)]
    pub fn of(screen: &'s Screen) -> Option<Self> {
        let (map, rest) = screen.words().split_first_chunk()?;
        let (pairs, rest) = rest.split_first_chunk()?;
        let (colours, rest) = rest.split_first_chunk()?;
        let (numbers, pointer) = rest.split_first_chunk()?;
        Some(Picture { map, pairs, colours, numbers, pointer })
    }

    /// A black picture, its tables made.
    pub fn clear(&self) {
        let black = u32::from(SOLID) * 0x1_0001;
        self.map.iter().for_each(|w| w.store(black, Relaxed));
        self.colours.iter().for_each(|w| w.store(0, Relaxed));
        self.set_colours(0, (BLACK, 0), (WHITE, 0xfff));
        for (word, (shape, white)) in self.pointer.iter().skip(1).zip(ARROW) {
            word.store(u32::from(shape) | u32::from(white) << 8, Relaxed);
        }
        self.point(None);
    }

    /// Two colours of glyphs: a number and 12 bits each.
    pub fn set_colours(&self, n: usize, fg: (u8, u16), bg: (u8, u16)) {
        let n = n % COLOURS;
        let two = |c: u16| u32::from(c) * 0x1_0001;
        self.colours[2 * n].store(two(bg.1), Relaxed);
        self.colours[2 * n + 1].store(two(fg.1 ^ bg.1), Relaxed);
        let (word, shift) = (&self.numbers[n / 4], 8 * (n % 4));
        let rest = word.load(Relaxed) & !(0xff << shift);
        word.store(rest | u32::from(bg.0 << 4 | fg.0) << shift, Relaxed);
    }

    /// The numbers of the two, the background's in the upper four bits.
    pub fn numbers(&self, n: usize) -> u32 {
        let n = n % COLOURS;
        self.numbers[n / 4].load(Relaxed) >> (8 * (n % 4)) & 0xff
    }

    pub fn entry(&self, column: usize, row: usize) -> u16 {
        let at = row * COLUMNS + column;
        let word = self.map.get(at / 2).map_or(0, |w| w.load(Relaxed));
        (word >> (16 * (at % 2))) as u16
    }

    pub fn set(&self, column: usize, row: usize, entry: u16) {
        let at = row * COLUMNS + column;
        if let Some(word) = self.map.get(at / 2) {
            put_half(word, at % 2, entry);
        }
    }

    /// The 16 colours, 12 bits each.
    pub fn palette(&self, colours: &[u16; 16]) {
        for (n, word) in self.pairs.iter().enumerate() {
            let (left, right) = (colours[n & 15], colours[n >> 4]);
            word.store(u32::from(left) | u32::from(right) << 16, Relaxed);
        }
    }

    /// Where the pointer's tip is.
    pub fn point(&self, at: Option<(u16, u16)>) {
        let place = at.map_or(HIDDEN, |(x, y)| u32::from(y) << 16 | u32::from(x));
        if let Some(word) = self.pointer.first() {
            word.store(place, Relaxed);
        }
    }

    /// The pointer's pixels in line `y`: the first one's place, the shape
    /// and which are white, the left one in bit 7.
    #[inline(always)]
    pub fn pointer(&self, y: usize) -> Option<(usize, u32)> {
        let (place, rows) = self.pointer.split_first()?;
        let place = place.load(Relaxed);
        let row = y.wrapping_sub((place >> 16) as usize);
        if row >= ARROW.len() {
            return None;
        }
        Some(((place & 0xffff) as usize, rows.get(row)?.load(Relaxed)))
    }

    /// The status bar's text, below the program's rows.
    pub fn status(&self, text: &str) {
        let rest = core::iter::repeat(' ');
        for (column, c) in text.chars().chain(rest).take(COLUMNS).enumerate() {
            // The pair `clear` has made: black on white.
            self.set(column, ROWS, GLYPH | u16::from(vt::glyph(c.into())));
        }
    }
}

const _: () = assert!(POINTER + 1 + ARROW.len() <= vt::HEIGHT * crate::COLUMNS);
const _: () = assert!(font::WIDTH == 8 && font::HEIGHT == 16);

/// Where the first of the words of `tile` is, counted back from the first
/// page's end: the pages come from the pool's end, each before the one
/// that was given before it, so that all tiles are one row of 64 bytes each.
pub const fn before_end(tile: usize) -> usize {
    16 * (tile + 1)
}

/// Half `n` of a word.
pub fn put_half(word: &AtomicU32, n: usize, half: u16) {
    let shift = 16 * (n % 2);
    word.store(word.load(Relaxed) & !(0xffff << shift) | u32::from(half) << shift, Relaxed);
}

/// Eight bits as eight pixels: the left one is bit 7, and the low four bits.
pub const fn mask(bits: u8) -> u32 {
    let (mut all, mut n) = (0, 0);
    while n < 8 {
        if bits >> (7 - n) & 1 != 0 {
            all |= 15 << (4 * n);
        }
        n += 1;
    }
    all
}
