//! A window's title bar, the monitor's first row: the program's icon, the
//! title, and the button that closes it. (There is no other window to go to,
//! so that there is nothing to minimize to.)

use crate::gdi32::{GetSysColor, Rect, screen};
use crate::user32::{SCREEN, WS_POPUP, Window};
use crate::*;

/// SM_CYCAPTION: a row of the monitor's font.
pub const HEIGHT: i32 = 16;
const LETTER: i32 = 8;

const HTCAPTION: usize = 2;
pub const HTCLOSE: usize = 20;

/// Where a window's title bar is: the monitor's first row, or a pop-up
/// window's own.
pub fn bar(w: &Window) -> Rect {
    if w.style & WS_POPUP == 0 {
        return Rect::new(0, 0, SCREEN.right, HEIGHT);
    }
    Rect::new(w.rect.left, w.rect.top, w.rect.right, w.rect.top + HEIGHT)
}

/// The button in a bar: within two tiles.
fn close(bar: &Rect) -> Rect {
    Rect::new(bar.right - 16, bar.top + 1, bar.right - 1, bar.bottom - 1)
}

/// What is at a place of the bar.
pub fn hit(bar: &Rect, p: (i32, i32)) -> usize {
    if close(bar).has(p) { HTCLOSE } else { HTCAPTION }
}

/// The bar.
pub fn draw(w: &Window) {
    let dc = screen((0, 0), SCREEN);
    let (back, ink) = (GetSysColor(2) as i32, GetSysColor(9));
    let bar = bar(w);
    dc.fill(bar, back);
    let icon = Icon::at(w.icon).filter(|_| w.style & WS_POPUP == 0);
    if let Some(icon) = &icon {
        icon.draw(&dc, (4, 0));
    }
    let x = bar.left + if icon.is_some() { 3 * LETTER } else { LETTER };
    let room = (bar.right - 16 - x) / LETTER;
    let title = w.text.get();
    dc.text((x, bar.top), &title[..title.len().min(room.max(0) as usize)], ink, back);
    button(&bar, false);
}

/// The button with its X, raised or held down.
pub fn button(bar: &Rect, down: bool) {
    let dc = screen((0, 0), SCREEN);
    let r = close(bar);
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

/// A 16 by 16 icon of 16 or 256 colours in a program's file: RT_ICON's
/// header, its colours, the pixels and which of them show nothing, the last
/// row first.
struct Icon {
    /// Bits of a pixel, 4 or 8.
    depth: usize,
    bytes: &'static [u8],
}

impl Icon {
    const fn size(depth: usize) -> usize {
        Self::pixels(depth) + 32 * depth + 64
    }

    const fn pixels(depth: usize) -> usize {
        40 + (4 << depth)
    }

    fn at(h: Handle) -> Option<Icon> {
        if h <= 0xffff {
            return None; // one of the system's
        }
        // SAFETY: only `load` makes such a handle, of an icon that long.
        unsafe {
            let depth = usize::from(*((h + 14) as *const u8));
            let bytes = core::slice::from_raw_parts(h as *const u8, Self::size(depth));
            Some(Icon { depth, bytes })
        }
    }

    fn draw(&self, dc: &gdi32::Dc, (left, top): (i32, i32)) {
        let pixels = Self::pixels(self.depth);
        let mask = pixels + 32 * self.depth;
        for y in 0..16 {
            let row = 15 - y;
            let colour = |x: usize| {
                if self.bytes[mask + 4 * row + x / 8] >> (7 - x % 8) & 1 != 0 {
                    return None;
                }
                let of = self.bytes[pixels + 2 * self.depth * row + x * self.depth / 8];
                let n = usize::from(match self.depth {
                    8 => of,
                    _ if x.is_multiple_of(2) => of >> 4,
                    _ => of & 15,
                });
                let [b, g, r] = [0, 1, 2].map(|k| i32::from(self.bytes[40 + 4 * n + k]));
                Some(classic([r, g, b]))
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

/// The nearest of Windows' 16 colours, as a COLORREF, to this one with its
/// colour three times as strong. The monitor has 16 colours for everything, the
/// first a program uses: an icon's many shades would take them from the
/// program, which has most of these anyway.
fn classic(rgb: [i32; 3]) -> i32 {
    let grey = (rgb[0] + rgb[1] + rgb[2]) / 3;
    let rgb = rgb.map(|v| (3 * v - 2 * grey).clamp(0, 255));
    let of = |n: i32| match n {
        7 => [192; 3],
        8 => [128; 3],
        _ => [0, 1, 2].map(|k| if n >> k & 1 == 0 { 0 } else { 128 + 127 * (n >> 3) }),
    };
    let far = |n: &i32| (0..3).map(|k| (rgb[k] - of(*n)[k]).pow(2)).sum::<i32>();
    let [r, g, b] = of((0..16).min_by_key(far).unwrap_or(0));
    r | g << 8 | b << 16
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
        // GRPICONDIR: 14 bytes for each icon. The one of 256 colours shows
        // more, even in 16.
        let of = |depth: u16| {
            (0..u32::from(half(group + 4)))
                .map(|n| group + 6 + 14 * n)
                .find(|&e| half(e) == 0x1010 && half(e + 6) == depth)
        };
        let one = of(8).or_else(|| of(4))?;
        let (icon, size) = find(RT_ICON, half(one + 12).into())?;
        let depth = half(icon + 14).into();
        (matches!(depth, 4 | 8) && size >= Icon::size(depth)).then_some(module + icon as usize)
    }
}
