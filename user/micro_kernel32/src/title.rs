//! A window's title bar, the monitor's first row: the program's icon, the
//! title, and the button that closes it. (There is no other window to go to,
//! so that there is nothing to minimize to.)

use crate::gdi32::{GetSysColor, Rect, screen};
use crate::user32::{SCREEN, Window};
use crate::*;

/// SM_CYCAPTION: a row of the monitor's font.
pub const HEIGHT: i32 = 16;
/// The button: within two tiles.
const CLOSE: Rect = Rect::new(SCREEN.right - 16, 1, SCREEN.right - 1, 15);
const LETTER: i32 = 8;

const HTCAPTION: usize = 2;
pub const HTCLOSE: usize = 20;

/// What is at a place of the bar.
pub fn hit(p: (i32, i32)) -> usize {
    if CLOSE.has(p) { HTCLOSE } else { HTCAPTION }
}

/// The bar.
pub fn draw(w: &Window) {
    let dc = screen((0, 0), SCREEN);
    let (back, ink) = (GetSysColor(2) as i32, GetSysColor(9));
    dc.fill(Rect::new(0, 0, CLOSE.left, HEIGHT), back);
    dc.fill(Rect::new(CLOSE.left, 0, SCREEN.right, HEIGHT), back);
    let icon = Icon::at(w.icon);
    if let Some(icon) = &icon {
        icon.draw(&dc, (4, 0));
    }
    let x = if icon.is_some() { 3 * LETTER } else { LETTER };
    let room = (CLOSE.left - x) / LETTER;
    let title = w.text.get();
    dc.text((x, 0), &title[..title.len().min(room as usize)], ink, back);
    button(false);
}

/// The button with its X, raised or held down.
pub fn button(down: bool) {
    let dc = screen((0, 0), SCREEN);
    let r = CLOSE;
    let (light, dark) = (GetSysColor(20) as i32, GetSysColor(6) as i32);
    let (above, below) = if down { (dark, light) } else { (light, dark) };
    dc.fill(r, below);
    dc.fill(Rect::new(r.left, r.top, r.right - 1, r.bottom - 1), above);
    dc.fill(Rect::new(r.left + 1, r.top + 1, r.right - 1, r.bottom - 1), GetSysColor(16) as i32);
    let edge = if down { (2, 1) } else { (1, 2) };
    let face = Rect::new(r.left + edge.0, r.top + edge.0, r.right - edge.1, r.bottom - edge.1);
    dc.fill(face, GetSysColor(15) as i32);
    let (x, y) = (r.left + 3 + i32::from(down), r.top + 3 + i32::from(down));
    for n in 0..7 {
        for x in [x + n, x + 6 - n] {
            dc.fill(Rect::new(x, y + n, x + 2, y + n + 1), dark);
        }
    }
}

// --- Icons ----------------------------------------------------------------------------

/// A 16 by 16 icon of 16 colours in a program's file: RT_ICON's header, its
/// colours, the pixels and which of them show nothing, the last row first.
struct Icon(&'static [u8; Self::SIZE]);

impl Icon {
    const SIZE: usize = 40 + 64 + 128 + 64;

    fn at(h: Handle) -> Option<Icon> {
        if h <= 0xffff {
            return None; // one of the system's
        }
        // SAFETY: only `load` makes such a handle, of an icon that long.
        Some(Icon(unsafe { &*(h as *const [u8; Self::SIZE]) }))
    }

    fn draw(&self, dc: &gdi32::Dc, (left, top): (i32, i32)) {
        for y in 0..16 {
            let row = 15 - y;
            let colour = |x: usize| {
                if self.0[232 + 4 * row + x / 8] >> (7 - x % 8) & 1 != 0 {
                    return None;
                }
                let two = self.0[104 + 8 * row + x / 2];
                let n = usize::from(if x.is_multiple_of(2) { two >> 4 } else { two & 15 });
                let [b, g, r] = [0, 1, 2].map(|k| i32::from(self.0[40 + 4 * n + k]));
                Some(r | g << 8 | b << 16)
            };
            let mut x = 0;
            while x < 16 {
                let of = colour(x);
                let end = (x..16).find(|&k| colour(k) != of).unwrap_or(16);
                let (y, from, to) = (top + y as i32, left + x as i32, left + end as i32);
                if let Some(of) = of {
                    dc.fill(Rect::new(from, y, to, y + 1), of);
                }
                x = end;
            }
        }
    }
}

/// The icon a program's file has under that number, as `Icon` wants it.
pub fn load(module: usize, id: usize) -> Option<Handle> {
    const RT_ICON: u32 = 3;
    const RT_GROUP_ICON: u32 = 14;
    // SAFETY: a mapped image's headers, and its resources as the headers
    // and the directories say.
    unsafe {
        let at = |rva: u32| (module + rva as usize) as *const u8;
        let word = |rva: u32| at(rva).cast::<u32>().read_unaligned();
        let half = |rva: u32| at(rva).cast::<u16>().read_unaligned();
        let root = word(word(0x3c) + 24 + 112 + 16);
        if root == 0 {
            return None;
        }
        // The entry for a number in a directory; no number: the first.
        let entry = |directory: u32, id: Option<u32>| {
            let from = root + (directory & 0x7fff_ffff);
            let count = u32::from(half(from + 12)) + u32::from(half(from + 14));
            (0..count)
                .map(|n| from + 16 + 8 * n)
                .find(|&e| id.is_none_or(|id| word(e) == id))
                .map(|e| word(e + 4))
        };
        let find = |kind: u32, id: u32| {
            let data = root + entry(entry(entry(0, Some(kind))?, Some(id))?, None)?;
            Some((word(data), word(data + 4) as usize))
        };
        let (group, _) = find(RT_GROUP_ICON, id as u32)?;
        // GRPICONDIR: 14 bytes for each icon.
        let one = (0..u32::from(half(group + 4)))
            .map(|n| group + 6 + 14 * n)
            .find(|&e| half(e) == 0x1010 && half(e + 6) == 4)?;
        let (icon, size) = find(RT_ICON, half(one + 12).into())?;
        (size >= Icon::SIZE).then_some(module + icon as usize)
    }
}
