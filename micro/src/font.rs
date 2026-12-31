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
