//! The monitor's font, 8 by 16 pixels: 255 characters of Spleen (Frederic
//! Cambus, BSD-2-Clause: micro/font/LICENSE), with the lines and blocks
//! that editors draw. build.rs makes the tables from its BDF file.

use core::sync::atomic::AtomicU8;

include!(concat!(env!("OUT_DIR"), "/font.rs"));

pub const WIDTH: usize = 8;
pub const HEIGHT: usize = 16;

/// The glyphs' rows as `BITS` has them. Nothing writes them: they are
/// atomics to be in RAM, copied from flash at the start, because the side
/// that draws must not wait for the flash (4 KB for every row to come in
/// time).
pub static ROWS: [[AtomicU8; 256]; HEIGHT] = {
    let mut rows = [const { [const { AtomicU8::new(0) }; 256] }; HEIGHT];
    let mut y = 0;
    while y < HEIGHT {
        let mut n = 0;
        while n < 256 {
            rows[y][n] = AtomicU8::new(BITS[y][n]);
            n += 1;
        }
        y += 1;
    }
    rows
};

/// The font in one size, for text in windows: it stays in flash.
pub struct Face {
    pub width: usize,
    pub height: usize,
    /// Rows above the line the characters stand on.
    pub ascent: usize,
    bits: &'static [u8],
}

include!(concat!(env!("OUT_DIR"), "/faces.rs"));

impl Face {
    /// A row of a character's pixels, the left one in bit 31. What the face
    /// lacks is a box.
    pub fn row(&self, c: u16, y: usize) -> u32 {
        let Some(n) = usize::from(c).checked_sub(0x20).filter(|&n| n < 95) else {
            let (left, right) = (self.width / 8, self.width - 1 - self.width / 8);
            let (top, bottom) = (self.height - self.ascent, self.ascent);
            let row = |a: usize, b: usize| u32::MAX << (31 - (b - a)) >> a;
            return match y {
                _ if y == top || y == bottom => row(left, right - 1),
                _ if y > top && y < bottom => row(left, left) | row(right - 1, right - 1),
                _ => 0,
            };
        };
        let bytes = self.width.div_ceil(8);
        let at = (n * self.height + y) * bytes;
        let row = self.bits.get(at..at + bytes).unwrap_or(&[]);
        row.iter().zip([24, 16, 8, 0]).fold(0, |all, (&b, shift)| all | u32::from(b) << shift)
    }
}
