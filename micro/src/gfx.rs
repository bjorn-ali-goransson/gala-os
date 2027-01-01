//! Drawing for programs with windows: rectangles, lines, polygons,
//! ellipses, text and blits, on the monitor's picture (`picture`) and on
//! the bitmaps a program has.
//!
//! There is no frame buffer. A surface is a grid of tiles of 8 by 16
//! pixels, four bits each, and an entry for each says what it shows: one
//! colour, a glyph, or a tile's 64 bytes, which it only has while something
//! of its own is drawn there. The bytes come from the program's page pool,
//! 63 tiles a page. A blit whose tiles line up copies entries: both
//! surfaces then show one tile, until one of them is drawn on. Where a
//! program draws the same thing in many places, tile by tile, equal tiles
//! are found when there is no free one left, before a page more is asked for
//! (`Painter::join`).
//!
//! The 16 colours are the first 16 a program uses (black and white are
//! always there), as exactly as the monitor's 12 bits have them; after
//! those it gets the nearest.
//!
//! Every coordinate and handle here is a program's: whatever they are,
//! nothing outside its surfaces is touched and the time is bounded.

use crate::font::Face;
use crate::picture::{self, BLACK, COLOURS, GLYPH, Picture, SOLID, WHITE, mask, put_half};
use crate::vt::{self, Screen};
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// A page of tiles, 16 words each. The first is no tile: its bytes count
/// how many entries show each of the page's.
pub type TilePage = [AtomicU32; 1024];

const PER_PAGE: usize = 64;
/// The most pages tiles may take.
pub const PAGES: usize = 64;
/// The bitmaps a program may have at once.
pub const BITMAPS: usize = 12;
/// The entries of a bitmap are in tiles too, 32 in each, and the places of
/// those in up to four more.
const ROOTS: usize = 4;
const MOST_ENTRIES: usize = ROOTS * 32 * 32;
/// The furthest coordinate either way.
pub const FAR: i32 = 0x7fff;
/// The points of a polygon.
pub const POINTS: usize = 64;
/// One of them (`FAR` at most): many are on the kernel's stack.
pub type Point = (i16, i16);

fn wide(&(x, y): &Point) -> (i32, i32) {
    (x.into(), y.into())
}
/// The widest pen.
const WIDEST: i32 = 64;

/// So many tiles are asked for between two looks for equal ones, and at most
/// after looks that found too few.
const WAIT: u32 = 32;
const LONGEST_WAIT: u32 = 4096;
/// The table of a look, on the stack: a picture has a few dozen kinds of
/// tiles, and with more some equal ones stay two.
const HASHES: usize = 128;

const TILE_WIDTH: i32 = 8;
const TILE_HEIGHT: i32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Rect { left, top, right, bottom }
    }

    fn and(self, o: Rect) -> Rect {
        Rect {
            left: self.left.max(o.left),
            top: self.top.max(o.top),
            right: self.right.min(o.right),
            bottom: self.bottom.min(o.bottom),
        }
    }

    fn is_empty(self) -> bool {
        self.left >= self.right || self.top >= self.bottom
    }

    /// The tiles it reaches: columns and rows.
    fn tiles(self) -> (core::ops::Range<i32>, core::ops::Range<i32>) {
        if self.is_empty() {
            return (0..0, 0..0);
        }
        (
            self.left / TILE_WIDTH..(self.right - 1) / TILE_WIDTH + 1,
            self.top / TILE_HEIGHT..(self.bottom - 1) / TILE_HEIGHT + 1,
        )
    }
}

#[derive(Clone, Copy)]
struct Bitmap {
    /// 0: there is none.
    width: u16,
    height: u16,
    roots: [u16; ROOTS],
}

impl Bitmap {
    const NONE: Self = Bitmap { width: 0, height: 0, roots: [0; ROOTS] };
}

/// Part of a surface: only that is drawn on.
#[derive(Clone, Copy)]
pub struct Area {
    surface: usize,
    clip: Rect,
}

/// How a figure is drawn: its inside and its line, each if it has one.
#[derive(Clone, Copy)]
pub struct Style {
    pub fill: Option<u8>,
    pub line: Option<u8>,
    pub width: i32,
}

pub struct Gfx<'a> {
    screen: Option<&'a Screen>,
    pages: [Option<&'a TilePage>; PAGES],
    /// How many there are, and where to look for a free tile first.
    held: usize,
    hint: usize,
    live: usize,
    /// The most tiles in use at once, and those there was no RAM for.
    pub most: usize,
    pub refused: u32,
    /// Tiles asked for since the last look for equal ones, and how many it
    /// takes for the next.
    asked: u32,
    wait: u32,
    /// Tiles that were equal to another.
    pub joined: u32,
    bitmaps: [Bitmap; BITMAPS],
    palette: [u16; 16],
    colours: usize,
    pairs: usize,
}

impl Default for Gfx<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> Gfx<'a> {
    pub const fn new() -> Self {
        Gfx {
            screen: None,
            pages: [None; PAGES],
            held: 0,
            hint: 0,
            live: 0,
            most: 0,
            refused: 0,
            asked: 0,
            wait: WAIT,
            joined: 0,
            bitmaps: [Bitmap::NONE; BITMAPS],
            palette: [0; 16],
            colours: 0,
            pairs: 1,
        }
    }

    /// Takes the monitor from the terminal.
    pub fn open(&mut self, screen: &'a Screen) {
        self.screen = Some(screen);
        self.palette = [0; 16];
        self.palette[usize::from(WHITE)] = 0xfff;
        self.colours = 2;
        self.pairs = 1;
        if let Some(p) = Picture::of(screen) {
            p.clear();
            p.palette(&self.palette);
        }
        screen.show_picture(true);
    }

    /// The monitor is the terminal's again.
    pub fn close(&mut self) {
        if let Some(screen) = self.screen.take() {
            screen.show_picture(false);
        }
    }

    pub fn is_open(&self) -> bool {
        self.screen.is_some()
    }

    /// Pages that hold tiles.
    pub fn held(&self) -> usize {
        self.held
    }

    /// Tiles in use.
    pub fn live(&self) -> usize {
        self.live
    }

    fn picture(&self) -> Option<Picture<'a>> {
        self.screen.and_then(Picture::of)
    }

    /// The colour nearest to a COLORREF (0x00bbggrr): its own if there is
    /// room for one more.
    pub fn colour(&mut self, colorref: u32) -> u8 {
        let part = |shift: u32| (((colorref >> shift & 0xff) * 15 + 127) / 255) as u16;
        let wanted = part(0) << 8 | part(8) << 4 | part(16);
        let used = self.colours.min(16);
        if let Some(n) = self.palette[..used].iter().position(|&c| c == wanted) {
            return n as u8;
        }
        if let Some(free) = self.palette.get_mut(self.colours)
            && self.screen.is_some()
        {
            *free = wanted;
            self.colours += 1;
            if let Some(p) = self.picture() {
                p.palette(&self.palette);
            }
            return (self.colours - 1) as u8;
        }
        let far = |c: u16| {
            let d = |shift: u16| {
                let d = i32::from(c >> shift & 15) - i32::from(wanted >> shift & 15);
                d * d
            };
            3 * d(8) + 6 * d(4) + d(0)
        };
        (0..used).min_by_key(|&n| far(self.palette[n])).unwrap_or(0) as u8
    }

    /// A colour as a COLORREF.
    pub fn colorref(&self, colour: u8) -> u32 {
        let c = u32::from(self.palette[usize::from(colour & 15)]);
        ((c >> 8 & 15) * 0x11) | ((c >> 4 & 15) * 0x1100) | ((c & 15) * 0x11_0000)
    }

    /// The place of a glyph's two colours, if one is left.
    fn pair(&mut self, fg: u8, bg: u8) -> Option<u16> {
        let p = self.picture()?;
        let (fg, bg) = (fg & 15, bg & 15);
        let wanted = u32::from(fg | bg << 4);
        if let Some(n) = (0..self.pairs).find(|&n| p.numbers(n) == wanted) {
            return Some(n as u16);
        }
        if self.pairs == COLOURS {
            return None;
        }
        let ink = |n: u8| (n, self.palette[usize::from(n)]);
        p.set_colours(self.pairs, ink(fg), ink(bg));
        self.pairs += 1;
        const { assert!(COLOURS == 128) };
        Some(self.pairs as u16 - 1)
    }

    // --- Tiles -------------------------------------------------------------

    fn word(&self, tile: u16, n: usize) -> Option<&'a AtomicU32> {
        let tile = usize::from(tile);
        let page = self.pages.get(tile / PER_PAGE).copied().flatten()?;
        page.get(page.len() - picture::before_end(tile % PER_PAGE) + n)
    }

    fn uses(&self, tile: u16) -> u32 {
        let n = usize::from(tile) % PER_PAGE;
        let count = self.word(tile - n as u16, n / 4);
        count.map_or(0, |w| w.load(Relaxed) >> (8 * (n % 4)) & 0xff)
    }

    fn set_uses(&self, tile: u16, uses: u32) {
        let n = usize::from(tile) % PER_PAGE;
        if let Some(w) = self.word(tile - n as u16, n / 4) {
            let shift = 8 * (n % 4);
            w.store(w.load(Relaxed) & !(0xff << shift) | uses << shift, Relaxed);
        }
    }

    /// A free tile among the pages there are, now used once.
    fn take(&mut self) -> Option<u16> {
        if self.live == self.held * (PER_PAGE - 1) {
            return None;
        }
        for n in 0..self.held {
            let at = (self.hint + n) % self.held;
            let counts = &self.pages[at]?.last_chunk::<{ PER_PAGE / 4 }>()?;
            for (k, w) in counts.iter().enumerate() {
                let w = w.load(Relaxed);
                let zeros = w.wrapping_sub(0x0101_0101) & !w & 0x8080_8080;
                if zeros != 0 {
                    let tile = (at * PER_PAGE + 4 * k) as u16 + (zeros.trailing_zeros() / 8) as u16;
                    self.hint = at;
                    self.set_uses(tile, 1);
                    self.live += 1;
                    self.most = self.most.max(self.live);
                    return Some(tile);
                }
            }
        }
        None
    }

    fn add(&mut self, page: &'a TilePage) {
        if let Some(slot) = self.pages.get_mut(self.held) {
            // The counts are the page's first tile, its last 64 bytes.
            let counts = &page[page.len() - PER_PAGE / 4..];
            counts.iter().for_each(|w| w.store(0, Relaxed));
            counts[0].store(1, Relaxed); // the counts' own
            *slot = Some(page);
            self.hint = self.held;
            self.held += 1;
        }
    }

    /// An entry shows its tile no longer.
    fn release(&mut self, entry: u16) {
        if is_tile(entry) {
            let uses = self.uses(entry).saturating_sub(1);
            self.set_uses(entry, uses);
            if uses == 0 {
                self.live = self.live.saturating_sub(1);
            }
        }
    }

    /// A row of a tile's pixels.
    fn row(&self, entry: u16, y: usize) -> u32 {
        if is_tile(entry) {
            self.word(entry, y).map_or(0, |w| w.load(Relaxed))
        } else if entry & GLYPH == 0 {
            u32::from(entry & 15) * 0x1111_1111
        } else {
            let pair = usize::from(entry >> 8 & 127);
            let colours = self.picture().map_or(0, |p| p.numbers(pair));
            let bits = crate::font::ROWS[y & 15][usize::from(entry & 0xff)].load(Relaxed);
            let (fg, bg) = (colours & 15, colours >> 4 & 15);
            (bg * 0x1111_1111) ^ (((fg ^ bg) * 0x1111_1111) & mask(bits))
        }
    }

    /// The number of a tile's bytes among `HASHES`.
    fn hash(&self, tile: u16) -> Option<usize> {
        let mut all = 0u32;
        for n in 0..16 {
            let word = self.word(tile, n)?.load(Relaxed);
            all = (all.rotate_left(5) ^ word).wrapping_mul(0x9e37_79b1);
        }
        Some(all as usize >> (32 - HASHES.ilog2()))
    }

    fn equal(&self, a: u16, b: u16) -> bool {
        (0..16).all(|n| self.row(a, n) == self.row(b, n))
    }

    // --- Surfaces ------------------------------------------------------------

    /// Surface 0 is the monitor; the others are bitmaps.
    pub fn size(&self, surface: usize) -> Option<(i32, i32)> {
        if surface == 0 {
            return self.screen.map(|_| (picture::WIDTH as i32, picture::HEIGHT as i32));
        }
        let b = self.bitmaps.get(surface - 1).filter(|b| b.width != 0)?;
        Some((b.width.into(), b.height.into()))
    }

    /// The part of a surface within `clip`.
    pub fn area(&self, surface: usize, clip: Rect) -> Option<Area> {
        let (width, height) = self.size(surface)?;
        Some(Area { surface, clip: clip.and(Rect::new(0, 0, width, height)) })
    }

    /// A black bitmap: its surface.
    pub fn bitmap(&mut self, width: i32, height: i32) -> Option<usize> {
        let (w, h) = (u16::try_from(width).ok()?, u16::try_from(height).ok()?);
        let tiles = usize::from(w).div_ceil(8) * usize::from(h).div_ceil(16);
        if w == 0 || h == 0 || tiles > MOST_ENTRIES {
            return None;
        }
        let n = self.bitmaps.iter().position(|b| b.width == 0)?;
        self.bitmaps[n] = Bitmap { width: w, height: h, roots: [0; ROOTS] };
        Some(n + 1)
    }

    pub fn free(&mut self, surface: usize) -> bool {
        let Some(b) = surface.checked_sub(1).and_then(|n| self.bitmaps.get_mut(n)) else {
            return false;
        };
        let b = core::mem::replace(b, Bitmap::NONE);
        for root in b.roots.into_iter().filter(|&r| r != 0) {
            for n in 0..32 {
                let list = self.half(root, n);
                if list != 0 {
                    for n in 0..32 {
                        self.release(self.half(list, n));
                    }
                    self.release(list);
                }
            }
            self.release(root);
        }
        b.width != 0
    }

    fn half(&self, tile: u16, n: usize) -> u16 {
        self.word(tile, n / 2).map_or(0, |w| (w.load(Relaxed) >> (16 * (n % 2))) as u16)
    }

    /// Where an entry of a bitmap is: the number of its tile's place, and
    /// its own in that tile.
    fn place(&self, surface: usize, column: i32, row: i32) -> Option<(usize, usize)> {
        let b = self.bitmaps.get(surface.checked_sub(1)?)?;
        let columns = usize::from(b.width).div_ceil(8);
        let at = row as usize * columns + column as usize;
        Some((at / 32, at % 32))
    }

    fn entry(&self, surface: usize, column: i32, row: i32) -> u16 {
        const NOTHING: u16 = SOLID | BLACK as u16;
        if surface == 0 {
            let p = self.picture();
            return p.map_or(NOTHING, |p| p.entry(column as usize, row as usize));
        }
        let Some((list, at)) = self.place(surface, column, row) else { return NOTHING };
        let root = self.bitmaps[surface - 1].roots.get(list / 32).copied().unwrap_or(0);
        if root == 0 {
            return NOTHING;
        }
        match self.half(root, list % 32) {
            0 => NOTHING,
            list => self.half(list, at),
        }
    }

    /// A row of eight pixels from `x` on, wherever they are; black outside.
    fn pixels(&self, surface: usize, (width, height): (i32, i32), x: i32, y: i32) -> u32 {
        if y < 0 || y >= height {
            return 0;
        }
        let (column, shift) = (x.div_euclid(8), 4 * x.rem_euclid(8) as u32);
        let row = |column: i32| {
            if column < 0 || column * 8 >= width {
                return 0;
            }
            self.row(self.entry(surface, column, y / 16), y as usize % 16)
        };
        if shift == 0 {
            row(column)
        } else {
            row(column) >> shift | row(column + 1) << (32 - shift)
        }
    }

    /// The colour of a pixel.
    pub fn pixel(&self, surface: usize, x: i32, y: i32) -> Option<u8> {
        let (width, height) = self.size(surface)?;
        if !(0..width).contains(&x) || !(0..height).contains(&y) {
            return None;
        }
        Some((self.pixels(surface, (width, height), x, y) & 15) as u8)
    }

    /// The program's part of the monitor as one number, for the log.
    pub fn digest(&self) -> u32 {
        let mut all = 0x811c_9dc5u32;
        for y in 0..picture::HEIGHT {
            for column in 0..picture::COLUMNS as i32 {
                let row = self.row(self.entry(0, column, (y / 16) as i32), y % 16);
                for n in 0..8 {
                    let colour = self.palette[(row >> (4 * n) & 15) as usize];
                    all = (all ^ u32::from(colour)).wrapping_mul(0x0100_0193);
                }
            }
        }
        all
    }

    /// What is always true (tests): every tile's uses counted.
    pub fn consistent(&self) -> Result<(), &'static str> {
        let mut live = 0;
        for tile in 0..(self.held * PER_PAGE) as u16 {
            if usize::from(tile) % PER_PAGE != 0 {
                live += usize::from(self.uses(tile) != 0);
            }
        }
        if live != self.live {
            return Err("the count of tiles in use is wrong");
        }
        let mut shown = 0;
        for surface in 0..=BITMAPS {
            let Some((w, h)) = self.size(surface) else { continue };
            for n in 0..(w + 7) / 8 * ((h + 15) / 16) {
                let columns = (w + 7) / 8;
                let entry = self.entry(surface, n % columns, n / columns);
                if is_tile(entry) {
                    if self.uses(entry) == 0 {
                        return Err("an entry shows a free tile");
                    }
                    shown += 1;
                }
            }
        }
        let bitmaps = self.bitmaps.iter().flat_map(|b| b.roots).filter(|&r| r != 0);
        let lists = |root| 1 + (0..32).filter(|&n| self.half(root, n) != 0).count() as u32;
        shown += bitmaps.map(lists).sum::<u32>();
        let tiles = (0..(self.held * PER_PAGE) as u16).filter(|t| usize::from(*t) % PER_PAGE != 0);
        if tiles.map(|t| self.uses(t)).sum::<u32>() != shown {
            return Err("a tile's uses are miscounted");
        }
        Ok(())
    }
}

fn is_tile(entry: u16) -> bool {
    entry & (GLYPH | SOLID) == 0
}

/// The pixels `from` to `to` (0 to 8) of a row.
fn between(from: i32, to: i32) -> u32 {
    let (from, to) = (from.clamp(0, 8) as u32, to.clamp(0, 8) as u32);
    if from >= to { 0 } else { u32::MAX << (4 * from) & u32::MAX >> (32 - 4 * to) }
}

/// Draws: `gfx` and where more pages for it come from.
pub struct Painter<'g, 'a> {
    pub gfx: &'g mut Gfx<'a>,
    pub more: &'g mut dyn FnMut() -> Option<&'a TilePage>,
}

impl Painter<'_, '_> {
    /// Entries whose tiles are equal show one of them from here on. (No
    /// entry the caller holds becomes wrong: a tile it counted a use of
    /// stays, and one that is free now has its bytes until it is taken.)
    #[inline(never)]
    fn join(&mut self) {
        let before = self.gfx.live;
        // The tiles seen, each at one of the eight places from its hash on:
        // different ones of a hash often stand next to each other.
        let mut seen = [0u16; HASHES];
        for surface in 0..=BITMAPS {
            let Some((width, height)) = self.gfx.size(surface) else { continue };
            let (columns, rows) = Rect::new(0, 0, width, height).tiles();
            for row in rows {
                for column in columns.clone() {
                    let entry = self.gfx.entry(surface, column, row);
                    if !is_tile(entry) {
                        continue;
                    }
                    let Some(hash) = self.gfx.hash(entry) else { continue };
                    let places = (0..8).map(|n| (hash + n) % seen.len());
                    // (Tile 0 is no tile.)
                    let fits = |&n: &usize| {
                        seen[n] == 0 || seen[n] == entry || self.gfx.equal(seen[n], entry)
                    };
                    let at = places.clone().find(fits).unwrap_or(hash);
                    let other = core::mem::replace(&mut seen[at], entry);
                    if other == 0 || other == entry || !self.gfx.equal(other, entry) {
                        continue;
                    }
                    let uses = self.gfx.uses(other);
                    if (1..255).contains(&uses) {
                        seen[at] = other;
                        self.gfx.set_uses(other, uses + 1);
                        self.set(surface, column, row, other);
                    }
                }
            }
        }
        let gone = before - self.gfx.live;
        self.gfx.joined = self.gfx.joined.saturating_add(gone as u32);
        self.gfx.asked = 0;
        self.gfx.wait =
            if gone >= WAIT as usize { WAIT } else { (2 * self.gfx.wait).min(LONGEST_WAIT) };
    }

    /// A tile of the caller's own, whatever is in it.
    fn new_tile(&mut self) -> Option<u16> {
        self.gfx.asked = self.gfx.asked.saturating_add(1);
        if let Some(tile) = self.gfx.take() {
            return Some(tile);
        }
        if self.gfx.asked >= self.gfx.wait {
            self.join();
            if let Some(tile) = self.gfx.take() {
                return Some(tile);
            }
        }
        if self.gfx.held < PAGES
            && let Some(page) = (self.more)()
        {
            self.gfx.add(page);
            return self.gfx.take();
        }
        self.gfx.refused = self.gfx.refused.saturating_add(1);
        None
    }

    fn new_list(&mut self, fill: u16) -> Option<u16> {
        let tile = self.new_tile()?;
        for n in 0..16 {
            self.gfx.word(tile, n)?.store(u32::from(fill) * 0x1_0001, Relaxed);
        }
        Some(tile)
    }

    /// The tile shows `entry` now, whose use the caller has counted.
    fn set(&mut self, surface: usize, column: i32, row: i32, entry: u16) {
        let old = self.gfx.entry(surface, column, row);
        if old == entry && !is_tile(entry) {
            return;
        }
        if surface == 0 {
            if let Some(p) = self.gfx.picture() {
                p.set(column as usize, row as usize, entry);
            }
        } else if self.set_in_bitmap(surface, column, row, entry).is_none() {
            self.gfx.release(entry); // no RAM: it stays as it was
            return;
        }
        self.gfx.release(old);
    }

    fn set_in_bitmap(&mut self, surface: usize, column: i32, row: i32, entry: u16) -> Option<()> {
        let (list, at) = self.gfx.place(surface, column, row)?;
        let b = surface - 1;
        if self.gfx.bitmaps[b].roots.get(list / 32) == Some(&0) {
            self.gfx.bitmaps[b].roots[list / 32] = self.new_list(0)?;
        }
        let root = *self.gfx.bitmaps[b].roots.get(list / 32)?;
        let tile = match self.gfx.half(root, list % 32) {
            0 => {
                let tile = self.new_list(SOLID | u16::from(BLACK))?;
                put_half(self.gfx.word(root, list % 32 / 2)?, list % 32, tile);
                tile
            }
            tile => tile,
        };
        put_half(self.gfx.word(tile, at / 2)?, at, entry);
        Some(())
    }

    /// The tile of an entry, its own bytes: what shows stays.
    fn own(&mut self, surface: usize, column: i32, row: i32) -> Option<u16> {
        let entry = self.gfx.entry(surface, column, row);
        if is_tile(entry) && self.gfx.uses(entry) == 1 {
            return Some(entry);
        }
        let tile = self.new_tile()?;
        for y in 0..16 {
            self.gfx.word(tile, y)?.store(self.gfx.row(entry, y), Relaxed);
        }
        self.set(surface, column, row, tile);
        // Not if a bitmap had no RAM for its entry.
        (self.gfx.entry(surface, column, row) == tile).then_some(tile)
    }

    /// Pixels of one tile's row: those of `mask` become `value`'s.
    fn blend(&mut self, surface: usize, column: i32, y: i32, mask: u32, value: u32) {
        let (row, y) = (y / 16, y as usize % 16);
        let entry = self.gfx.entry(surface, column, row);
        let old = self.gfx.row(entry, y);
        if (old ^ value) & mask == 0 {
            return;
        }
        if let Some(tile) = self.own(surface, column, row)
            && let Some(word) = self.gfx.word(tile, y)
        {
            word.store(old & !mask | value & mask, Relaxed);
        }
    }

    /// The same for eight pixels anywhere, within the area.
    fn blend_at(&mut self, a: &Area, x: i32, y: i32, mask: u32, value: u32) {
        if y < a.clip.top || y >= a.clip.bottom {
            return;
        }
        let mask = mask & between(a.clip.left - x, a.clip.right - x);
        let (column, shift) = (x.div_euclid(8), 4 * x.rem_euclid(8) as u32);
        if mask << shift != 0 {
            self.blend(a.surface, column, y, mask << shift, value << shift);
        }
        if shift != 0 && mask >> (32 - shift) != 0 {
            self.blend(a.surface, column + 1, y, mask >> (32 - shift), value >> (32 - shift));
        }
    }

    fn span(&mut self, a: &Area, y: i32, left: i32, right: i32, colour: u8) {
        let (left, right) = (left.max(a.clip.left), right.min(a.clip.right));
        if y < a.clip.top || y >= a.clip.bottom || left >= right {
            return;
        }
        for column in left / 8..(right - 1) / 8 + 1 {
            let mask = between(left - 8 * column, right - 8 * column);
            self.blend(a.surface, column, y, mask, u32::from(colour) * 0x1111_1111);
        }
    }

    /// Tiles in `rect` that have become plain give their bytes back.
    fn tidy(&mut self, a: &Area, rect: Rect) {
        let (columns, rows) = rect.and(a.clip).tiles();
        for row in rows {
            for column in columns.clone() {
                let entry = self.gfx.entry(a.surface, column, row);
                if !is_tile(entry) {
                    continue;
                }
                let first = self.gfx.row(entry, 0);
                if first == (first & 15) * 0x1111_1111
                    && (1..16).all(|y| self.gfx.row(entry, y) == first)
                {
                    self.set(a.surface, column, row, SOLID | (first & 15) as u16);
                }
            }
        }
    }

    pub fn fill(&mut self, a: &Area, rect: Rect, colour: u8) {
        let rect = rect.and(a.clip);
        let (columns, rows) = rect.tiles();
        for row in rows {
            let (top, bottom) = (rect.top.max(16 * row), rect.bottom.min(16 * row + 16));
            for column in columns.clone() {
                let mask = between(rect.left - 8 * column, rect.right - 8 * column);
                if mask == u32::MAX && bottom - top == 16 {
                    self.set(a.surface, column, row, SOLID | u16::from(colour & 15));
                    continue;
                }
                for y in top..bottom {
                    self.blend(a.surface, column, y, mask, u32::from(colour) * 0x1111_1111);
                }
            }
        }
        self.tidy(a, rect);
    }

    /// A rectangle without its right column and last row; its line lies
    /// inside.
    pub fn rectangle(&mut self, a: &Area, r: Rect, style: Style) {
        let mut inside = r;
        if let Some(line) = style.line {
            let w = style.width.clamp(1, WIDEST);
            let (right, bottom) = ((r.right - w).max(r.left), (r.bottom - w).max(r.top));
            inside = Rect::new((r.left + w).min(right), (r.top + w).min(bottom), right, bottom);
            self.fill(a, Rect { bottom: inside.top, ..r }, line);
            self.fill(a, Rect { top: inside.bottom, ..r }, line);
            self.fill(a, Rect { right: inside.left, ..r }, line);
            self.fill(a, Rect { left: inside.right, ..r }, line);
        }
        if let Some(fill) = style.fill {
            self.fill(a, inside, fill);
        }
    }

    /// The ellipse in `r`; its line lies inside.
    pub fn ellipse(&mut self, a: &Area, r: Rect, style: Style) {
        let w = if style.line.is_some() { style.width.clamp(1, WIDEST) } else { 0 };
        let inner = Rect::new(r.left + w, r.top + w, r.right - w, r.bottom - w);
        for y in r.top.max(a.clip.top)..r.bottom.min(a.clip.bottom) {
            let Some((left, right)) = chord(r, y) else { continue };
            let hole = chord(inner, y);
            if let Some(line) = style.line {
                let (from, to) = hole.unwrap_or((right, right));
                self.span(a, y, left, from, line);
                self.span(a, y, to, right, line);
            }
            if let (Some(fill), Some((from, to))) = (style.fill, hole) {
                self.span(a, y, from, to, fill);
            }
        }
        self.tidy(a, r);
    }

    /// Lines from point to point. The last point is not drawn, as GDI's
    /// lines leave it to the next one.
    pub fn lines(&mut self, a: &Area, points: &[Point], closed: bool, colour: u8, width: i32) {
        let width = width.clamp(1, WIDEST);
        let mut reach = Rect::new(FAR, FAR, -FAR, -FAR);
        let ends = points.iter().skip(1).chain(points.first().filter(|_| closed));
        for (from, to) in points.iter().zip(ends) {
            self.line(a, wide(from), wide(to), colour, width);
        }
        for (x, y) in points.iter().map(wide) {
            reach.left = reach.left.min(x - width);
            reach.top = reach.top.min(y - width);
            reach.right = reach.right.max(x + width);
            reach.bottom = reach.bottom.max(y + width);
        }
        self.tidy(a, reach);
    }

    fn line(&mut self, a: &Area, from: (i32, i32), to: (i32, i32), colour: u8, width: i32) {
        let (mut x, mut y) = from;
        let (dx, dy) = ((to.0 - x).abs(), (to.1 - y).abs());
        let (step_x, step_y) = ((to.0 - x).signum(), (to.1 - y).signum());
        let mut error = dx - dy;
        // Half of the pen on each side; a wide one has round enough ends.
        let before = width / 2;
        let mut left = dx.max(dy);
        // A wide line has its last point: the pen is there.
        left += i32::from(width > 1);
        while left > 0 {
            for n in 0..width {
                self.span(a, y - before + n, x - before, x - before + width, colour);
            }
            let twice = 2 * error;
            if twice > -dy {
                error -= dy;
                x += step_x;
            }
            if twice < dx {
                error += dx;
                y += step_y;
            }
            left -= 1;
        }
    }

    /// The inside of a polygon, where it crosses itself every other part
    /// (ALTERNATE).
    pub fn polygon(&mut self, a: &Area, points: &[Point], style: Style) {
        let points = &points[..points.len().min(POINTS)];
        let top = points.iter().map(|p| i32::from(p.1)).min().unwrap_or(0);
        let bottom = points.iter().map(|p| i32::from(p.1)).max().unwrap_or(0);
        if let Some(fill) = style.fill {
            for y in top.max(a.clip.top)..bottom.min(a.clip.bottom) {
                let (mut at, mut count) = ([0i16; POINTS], 0);
                let ends = points.iter().skip(1).chain(points.first());
                for (p, q) in points.iter().zip(ends) {
                    let (p, q) = (wide(p), wide(q));
                    let (p, q) = if p.1 <= q.1 { (p, q) } else { (q, p) };
                    if y < p.1 || y >= q.1 {
                        continue;
                    }
                    // Up to the next whole pixel.
                    let (dx, dy) = (i64::from(q.0 - p.0), i64::from(q.1 - p.1));
                    let x = -(-dx * i64::from(y - p.1)).div_euclid(dy);
                    at[count] = (p.0 + x as i32) as i16; // between the two
                    count += 1;
                }
                let at = &mut at[..count];
                at.sort_unstable();
                for pair in at.chunks_exact(2) {
                    self.span(a, y, pair[0].into(), pair[1].into(), fill);
                }
            }
        }
        if let Some(line) = style.line {
            self.lines(a, points, true, line, style.width);
        }
        let left = points.iter().map(|p| i32::from(p.0)).min().unwrap_or(0);
        let right = points.iter().map(|p| i32::from(p.0)).max().unwrap_or(0);
        self.tidy(a, Rect::new(left, top, right, bottom));
    }

    /// Characters from (x, y) down and to the right.
    pub fn text(
        &mut self,
        a: &Area,
        (mut x, y): (i32, i32),
        (face, bold): (&Face, bool),
        (fg, bg): (u8, Option<u8>),
        text: &[u16],
    ) {
        let (width, height) = (face.width as i32, face.height as i32);
        let whole = !bold && (width, height) == (8, 16) && y.rem_euclid(16) == 0;
        for &c in text {
            let cell = Rect::new(x, y, x + width, y + height);
            x = x.saturating_add(width);
            let seen = cell.and(a.clip);
            if seen.is_empty() {
                continue;
            }
            if whole && seen == cell && cell.left.rem_euclid(8) == 0 {
                let (column, row) = (cell.left / 8, y / 16);
                let entry = self.gfx.entry(a.surface, column, row);
                let plain = (entry & (GLYPH | SOLID) == SOLID).then_some((entry & 15) as u8);
                if let Some(bg) = bg.or(plain) {
                    let glyph = vt::glyph(c.into());
                    let new = if c == 0x20 {
                        Some(SOLID | u16::from(bg))
                    } else {
                        self.gfx.pair(fg, bg).map(|p| GLYPH | p << 8 | u16::from(glyph))
                    };
                    if let Some(new) = new {
                        self.set(a.surface, column, row, new);
                        continue;
                    }
                }
            }
            if let Some(bg) = bg {
                self.fill(a, cell, bg);
            }
            for n in 0..height {
                let mut bits = face.row(c, n as usize);
                if bold {
                    // Thicker by an eighth of the character's width.
                    (0..width.max(8) / 8).for_each(|_| bits |= bits >> 1);
                }
                let mut at = cell.left;
                while bits != 0 {
                    let pixels = mask((bits >> 24) as u8);
                    self.blend_at(a, at, y + n, pixels, u32::from(fg) * 0x1111_1111);
                    bits <<= 8;
                    at += 8;
                }
            }
        }
    }

    /// Copies `rect`'s pixels from `from` in another surface or the same
    /// one. Whole tiles that line up are shared.
    pub fn blit(&mut self, a: &Area, rect: Rect, source: usize, from: (i32, i32)) {
        let Some(size) = self.gfx.size(source) else { return };
        let (dx, dy) = (from.0 - rect.left, from.1 - rect.top);
        // What the source has.
        let there = Rect::new(-dx, -dy, size.0 - dx, size.1 - dy);
        let rect = rect.and(a.clip).and(there);
        let (columns, rows) = rect.tiles();
        let (columns_back, rows_back) = (dx < 0, dy < 0);
        let aligned = dx.rem_euclid(8) == 0 && dy.rem_euclid(16) == 0;
        let turn = |r: &core::ops::Range<i32>, n: i32, back: bool| {
            if back { r.end - 1 - n } else { r.start + n }
        };
        for n in 0..rows.len() as i32 {
            let row = turn(&rows, n, rows_back);
            let lines = rect.top.max(16 * row)..rect.bottom.min(16 * row + 16);
            for n in 0..columns.len() as i32 {
                let column = turn(&columns, n, columns_back);
                let mask = between(rect.left - 8 * column, rect.right - 8 * column);
                if aligned && mask == u32::MAX && lines.len() == 16 {
                    let entry = self.gfx.entry(source, column + dx / 8, row + dy / 16);
                    let uses = if is_tile(entry) { self.gfx.uses(entry) } else { 0 };
                    if uses < 255 {
                        if is_tile(entry) {
                            self.gfx.set_uses(entry, uses + 1);
                        }
                        self.set(a.surface, column, row, entry);
                        continue;
                    }
                }
                for n in 0..lines.len() as i32 {
                    let y = turn(&lines, n, rows_back);
                    let value = self.gfx.pixels(source, size, 8 * column + dx, y + dy);
                    self.blend(a.surface, column, y, mask, value);
                }
            }
        }
        if !aligned {
            self.tidy(a, rect);
        }
    }
}

/// Where the ellipse in `r` begins and ends in row `y`.
fn chord(r: Rect, y: i32) -> Option<(i32, i32)> {
    let (w, h) = (i64::from(r.right) - i64::from(r.left), i64::from(r.bottom) - i64::from(r.top));
    if w <= 0 || h <= 0 || y < r.top || y >= r.bottom {
        return None;
    }
    // Twice the distance from the middle to a pixel's: (2x + 1 - w) / w and
    // the same of y are on the unit circle.
    let v = 2 * i64::from(y - r.top) + 1 - h;
    // Half of the chord's length, twice: w * sqrt(h*h - v*v) / h.
    let half = (w * w * (h * h - v * v) / (h * h)).max(0).isqrt();
    let left = (w - half) / 2;
    let left = left.min((w - 1) / 2) as i32;
    Some((r.left + left, r.right - left))
}
