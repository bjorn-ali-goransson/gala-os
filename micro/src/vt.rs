//! A terminal of its own for the board: what programs write, as characters
//! and colours in RAM, for a monitor (`dvi`).
//!
//! `Vt` is a `Platform` around the board's: the output also goes on to the
//! serial line unchanged. It follows the VT100's controls and those of
//! xterm's that editors use: colours (16, 256, and 24 bits, kept to 4 bits
//! a part), the cursor, scrolling regions, insertion and deletion, the line
//! drawing set, and the questions a program waits on (what the terminal is,
//! where the cursor stands), which it answers only if no terminal at the
//! other end does.
//!
//! Whatever is written, every number is brought within the screen, and a
//! sequence costs at most a screen's worth of work.
//!
//! Named limits: there is one screen, so the "other" one is this one
//! cleared; bold is a brighter colour, italic and blinking text are plain;
//! a character of double width shows as the sign for a missing one;
//! combining characters are left out; tab stops are every 8 columns.

use crate::font::CODES;
use crate::gfx::TilePage;
use crate::kernel::Platform;
use crate::mem::Page;
use crate::picture::Picture;
#[cfg(feature = "graphics")]
use crate::title;
use crate::{COLUMNS, ROWS};
#[cfg(feature = "graphics")]
use core::sync::atomic::Ordering;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// The programs' rows and the status bar's.
pub const HEIGHT: usize = ROWS + 1;
/// The words of `Screen::under` a row has.
const UNDER: usize = COLUMNS.div_ceil(32);
/// No cursor.
const HIDDEN: u32 = u32::MAX;

/// A cell: the glyph, and 12 bits (red, green, blue) of each colour.
const fn cell(glyph: u8, fg: u16, bg: u16) -> u32 {
    glyph as u32 | (fg as u32 & 0xfff) << 8 | (bg as u32 & 0xfff) << 20
}

const SPACE: u8 = 1;
const TEXT: u16 = 0xccc;
const BLANK: u32 = cell(SPACE, TEXT, 0);
/// White on the dark blue of Windows' title bars.
#[cfg(feature = "graphics")]
const BAR: u32 = cell(SPACE, 0xfff, 0x008);

/// What the monitor shows. The kernel writes it and the monitor's side
/// reads it at any moment: each cell is whole, and a change shows within a
/// frame.
pub struct Screen {
    cells: [[AtomicU32; COLUMNS]; HEIGHT],
    /// Underlined: a bit for each cell.
    under: [[AtomicU32; UNDER]; HEIGHT],
    /// Row * 256 + column, or `HIDDEN`.
    cursor: AtomicU32,
    /// Not 0: a program's picture is where the text was (`picture`).
    #[cfg(feature = "graphics")]
    picture: AtomicU32,
    /// The row above the text (`title`), and that nothing in it is
    /// underlined.
    #[cfg(feature = "graphics")]
    title: ([AtomicU32; COLUMNS], [AtomicU32; UNDER]),
}

/// The rows the monitor has above the text.
pub const TITLE: usize = cfg!(feature = "graphics") as usize;

impl Default for Screen {
    fn default() -> Self {
        Self::new()
    }
}

impl Screen {
    pub const fn new() -> Self {
        Screen {
            cells: [const { [const { AtomicU32::new(BLANK) }; COLUMNS] }; HEIGHT],
            under: [const { [const { AtomicU32::new(0) }; UNDER] }; HEIGHT],
            cursor: AtomicU32::new(HIDDEN),
            #[cfg(feature = "graphics")]
            picture: AtomicU32::new(0),
            #[cfg(feature = "graphics")]
            title: (
                [const { AtomicU32::new(BLANK) }; COLUMNS],
                [const { AtomicU32::new(0) }; UNDER],
            ),
        }
    }

    /// The monitor's rows: the title bar's, if it has one, and `row`'s.
    #[inline(always)]
    pub fn line(&self, row: usize) -> Option<(&[AtomicU32; COLUMNS], &[AtomicU32; UNDER], usize)> {
        #[cfg(feature = "graphics")]
        if row == 0 {
            return Some((&self.title.0, &self.title.1, usize::MAX));
        }
        self.row(row - TITLE)
    }

    /// The title bar of a program, or an empty row for none.
    #[cfg(feature = "graphics")]
    pub fn set_title(&self, title: &str) {
        let blank = if title.is_empty() { BLANK } else { BAR };
        self.title.0.iter().for_each(|w| w.store(blank, Relaxed));
        if !title.is_empty() {
            title.chars().enumerate().for_each(|(n, c)| self.title_char(n, c.into()));
            for (to, c) in self.title.0[title::X..].iter().zip([' ', '\u{d7}', ' ']) {
                to.store(cell(glyph(c.into()), 0, 0xccc), Relaxed);
            }
        }
    }

    #[cfg(feature = "graphics")]
    fn title_char(&self, n: usize, c: u32) {
        let place = self.title.0.get(title::TEXT).and_then(|row| row.get(n));
        if let Some(to) = place {
            to.store(BAR & !0xff | u32::from(glyph(c)), Relaxed);
        }
    }

    /// The title bar's cell as `at` has one.
    #[cfg(feature = "graphics")]
    pub fn title_at(&self, column: usize) -> Option<(char, u16, u16)> {
        let cell = self.title.0.get(column)?.load(Relaxed);
        let code = (cell as usize & 0xff).checked_sub(1).and_then(|n| CODES.get(n));
        let c = code.and_then(|&c| char::from_u32(c.into())).unwrap_or('\u{fffd}');
        Some((c, (cell >> 8 & 0xfff) as u16, (cell >> 20) as u16))
    }

    /// Whether it shows a picture; the terminal then writes nothing.
    #[cfg(feature = "graphics")]
    #[inline(always)]
    pub fn has_picture(&self) -> bool {
        self.picture.load(Relaxed) != 0
    }

    /// (An image without the feature `graphics` shows none.)
    #[cfg(not(feature = "graphics"))]
    #[inline(always)]
    pub const fn has_picture(&self) -> bool {
        false
    }

    /// The text's memory, for `picture`.
    #[inline(always)]
    pub fn words(&self) -> &[AtomicU32] {
        self.cells.as_flattened()
    }

    /// Gives the text's memory to a picture, or takes it back, empty.
    pub fn show_picture(&self, on: bool) {
        if on {
            self.cursor.store(HIDDEN, Relaxed);
        } else {
            self.words().iter().for_each(|w| w.store(BLANK, Relaxed));
            self.under.as_flattened().iter().for_each(|w| w.store(0, Relaxed));
        }
        // After what it says is so.
        #[cfg(feature = "graphics")]
        self.picture.store(on.into(), Ordering::Release);
    }

    /// A row's cells and underlines, and the column of the cursor in it.
    #[inline(always)]
    pub fn row(&self, row: usize) -> Option<(&[AtomicU32; COLUMNS], &[AtomicU32; UNDER], usize)> {
        let cursor = self.cursor.load(Relaxed);
        let column = if cursor >> 8 == row as u32 { cursor as usize & 0xff } else { usize::MAX };
        Some((self.cells.get(row)?, self.under.get(row)?, column))
    }

    /// A cell's character (U+FFFD: one the font lacks), its two colours and
    /// whether it is underlined.
    pub fn at(&self, row: usize, column: usize) -> Option<(char, u16, u16, bool)> {
        let cell = self.cells.get(row)?.get(column)?.load(Relaxed);
        let code = (cell as usize & 0xff).checked_sub(1).and_then(|n| CODES.get(n));
        let c = code.and_then(|&c| char::from_u32(c.into())).unwrap_or('\u{fffd}');
        let under = self.under[row][column / 32].load(Relaxed) >> (column % 32) & 1 != 0;
        Some((c, (cell >> 8 & 0xfff) as u16, (cell >> 20) as u16, under))
    }

    /// Where the cursor shows, if it does: row and column.
    pub fn cursor(&self) -> Option<(usize, usize)> {
        let at = self.cursor.load(Relaxed);
        (at != HIDDEN).then_some((at as usize >> 8, at as usize & 0xff))
    }

    fn set(&self, row: usize, column: usize, cell: u32, under: bool) {
        if self.has_picture() {
            return;
        }
        if let (Some(cells), Some(unders)) = (self.cells.get(row), self.under.get(row))
            && let (Some(to), Some(bits)) = (cells.get(column), unders.get(column / 32))
        {
            to.store(cell, Relaxed);
            let bit = 1 << (column % 32);
            let old = bits.load(Relaxed);
            let new = if under { old | bit } else { old & !bit };
            if new != old {
                bits.store(new, Relaxed);
            }
        }
    }

    fn copy(&self, from: (usize, usize), to: (usize, usize)) {
        let Some((cells, unders, _)) = self.row(from.0) else { return };
        if let (Some(cell), Some(bits)) = (cells.get(from.1), unders.get(from.1 / 32)) {
            let under = bits.load(Relaxed) >> (from.1 % 32) & 1 != 0;
            self.set(to.0, to.1, cell.load(Relaxed), under);
        }
    }

    fn copy_row(&self, from: usize, to: usize) {
        if self.has_picture() {
            return;
        }
        let (Some(a), Some(b)) = (self.row(from), self.row(to)) else { return };
        for (from, to) in a.0.iter().zip(b.0).chain(a.1.iter().zip(b.1)) {
            to.store(from.load(Relaxed), Relaxed);
        }
    }

    fn blank(&self, row: usize, columns: core::ops::Range<usize>, cell: u32) {
        for column in columns {
            self.set(row, column, cell, false);
        }
    }

    /// Text of a kernel that has failed, on a screen of its own: what the
    /// terminal was doing may be lost. `at` keeps the place from one byte
    /// to the next, and is `REPORT` at first.
    pub fn report(&self, at: &AtomicU32, byte: u8) {
        const IN_SEQUENCE: u32 = 1 << 31;
        let mut place = at.load(Relaxed);
        if place == REPORT {
            if self.has_picture() {
                self.show_picture(false);
            }
            for row in 0..HEIGHT {
                self.blank(row, 0..COLUMNS, BLANK);
            }
            self.cursor.store(HIDDEN, Relaxed);
            place = 0;
        }
        let (mut row, mut column) = ((place & 0xffff) as usize / 256, place as usize & 0xff);
        let mut sequence = place & IN_SEQUENCE;
        match byte {
            _ if sequence != 0 => {
                if byte.is_ascii_alphabetic() {
                    sequence = 0;
                }
            }
            0x1b => sequence = IN_SEQUENCE,
            b'\r' => column = 0,
            b'\n' => row += 1,
            b' '..=b'~' => {
                if column >= COLUMNS {
                    (row, column) = (row + 1, 0);
                }
                // The first lines say the most: they stay.
                self.set(row, column, cell(byte - b' ' + SPACE, 0xfff, 0x00a), false);
                column += 1;
            }
            _ => {}
        }
        at.store(sequence | (row.min(HEIGHT) * 256 + column) as u32, Relaxed);
    }
}

/// `Screen::report`'s place before the first byte.
pub const REPORT: u32 = 0x7fff_ffff;

/// The glyph of a character.
pub fn glyph(c: u32) -> u8 {
    match c {
        0x20..=0x7e => (c - 0x20) as u8 + SPACE,
        _ => u16::try_from(c)
            .ok()
            .and_then(|c| CODES.binary_search(&c).ok())
            .map_or(0, |n| n as u8 + 1),
    }
}

/// How many cells a character takes: 0 for those that change the one
/// before, 2 for the wide ones of East Asia and most pictures.
fn width(c: u32) -> usize {
    match c {
        0x300..=0x36f | 0x200b..=0x200f | 0x2060 | 0xfe00..=0xfe0f | 0xfeff | 0xe0100..=0xe01ef => {
            0
        }
        0x1100..=0x115f
        | 0x2e80..=0x303e
        | 0x3041..=0xa4cf
        | 0xac00..=0xd7a3
        | 0xf900..=0xfaff
        | 0xfe30..=0xfe6f
        | 0xff00..=0xff60
        | 0xffe0..=0xffe6
        | 0x1f300..=0x1f64f
        | 0x1f680..=0x1f6ff
        | 0x1f900..=0x1f9ff
        | 0x20000..=0x3fffd => 2,
        _ => 1,
    }
}

/// The DEC line drawing set from 0x60 on (what the font lacks: spaces).
const DRAWING: [u16; 31] = [
    0x25c6, 0x2592, 0x20, 0x20, 0x20, 0x20, 0xb0, 0xb1, 0x20, 0x20, 0x2518, 0x2510, 0x250c, 0x2514,
    0x253c, 0x2500, 0x2500, 0x2500, 0x2500, 0x2500, 0x251c, 0x2524, 0x2534, 0x252c, 0x2502, 0x2264,
    0x2265, 0x3c0, 0x23, 0xa3, 0xb7,
];

/// The first 16 colours, the PC's.
const PALETTE: [u16; 16] = [
    0x000, 0xa00, 0x0a0, 0xa50, 0x00a, 0xa0a, 0x0aa, 0xaaa, 0x555, 0xf55, 0x5f5, 0xff5, 0x55f,
    0xf5f, 0x5ff, 0xfff,
];

const fn rgb(r: u16, g: u16, b: u16) -> u16 {
    const fn part(p: u16) -> u16 {
        let p = if p > 255 { 255 } else { p };
        (p * 15 + 127) / 255
    }
    part(r) << 8 | part(g) << 4 | part(b)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Colour {
    /// The terminal's own, for text or behind it.
    Default,
    /// Of the first 16.
    Basic(u8),
    Rgb(u16),
}

impl Colour {
    fn of_256(n: u16) -> Self {
        match n {
            0..=15 => Colour::Basic(n as u8),
            16..=231 => {
                let part = |p: u16| if p == 0 { 0 } else { 55 + 40 * p };
                let n = n - 16;
                Colour::Rgb(rgb(part(n / 36), part(n / 6 % 6), part(n % 6)))
            }
            232..=255 => {
                let grey = 8 + 10 * (n - 232);
                Colour::Rgb(rgb(grey, grey, grey))
            }
            _ => Colour::Default,
        }
    }

    fn value(self, default: u16) -> u16 {
        match self {
            Colour::Default => default,
            Colour::Basic(n) => PALETTE[usize::from(n) % 16],
            Colour::Rgb(c) => c,
        }
    }
}

/// How characters are drawn (SGR).
#[derive(Clone, Copy)]
struct Pen {
    fg: Colour,
    bg: Colour,
    bold: bool,
    faint: bool,
    under: bool,
    reverse: bool,
    hidden: bool,
}

impl Pen {
    const PLAIN: Pen = Pen {
        fg: Colour::Default,
        bg: Colour::Default,
        bold: false,
        faint: false,
        under: false,
        reverse: false,
        hidden: false,
    };

    fn colours(&self) -> (u16, u16) {
        let mut fg = match self.fg {
            Colour::Default if self.bold => 0xfff,
            Colour::Basic(n) if self.bold && n < 8 => PALETTE[usize::from(n) + 8],
            c => c.value(TEXT),
        };
        if self.faint {
            fg = fg >> 1 & 0x777;
        }
        let bg = self.bg.value(0);
        let (fg, bg) = if self.reverse { (bg, fg) } else { (fg, bg) };
        (if self.hidden { bg } else { fg }, bg)
    }

    /// What an erased cell becomes.
    fn blank(&self) -> u32 {
        cell(SPACE, TEXT, self.bg.value(0))
    }
}

/// What DECSC keeps.
#[derive(Clone, Copy)]
struct Cursor {
    row: usize,
    column: usize,
    /// The last column was written: the next character goes to a new line.
    full: bool,
    pen: Pen,
    origin: bool,
    /// G0 and G1: whether each is the line drawing set; which is in use.
    drawing: [bool; 2],
    shifted: bool,
}

impl Cursor {
    const HOME: Cursor = Cursor {
        row: 0,
        column: 0,
        full: false,
        pen: Pen::PLAIN,
        origin: false,
        drawing: [false; 2],
        shifted: false,
    };
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Ground,
    /// A character of UTF-8: bytes still to come.
    Utf8(u8),
    Escape,
    /// `ESC (` and the like: the first intermediate byte.
    Intermediate(u8),
    Csi,
    /// `ESC ]` and other strings, to `ESC \` or BEL.
    Text,
}

const MAX_ARGS: usize = 20;

#[derive(Clone, Copy)]
struct Csi {
    args: [u16; MAX_ARGS],
    /// Which came after a colon.
    parts: u32,
    len: usize,
    /// `?`, `>`, `!`, a space, ...: the last of them.
    mark: u8,
}

impl Csi {
    const NEW: Csi = Csi { args: [0; MAX_ARGS], parts: 0, len: 1, mark: 0 };

    fn arg(&self, n: usize) -> u16 {
        if n < self.len { self.args.get(n).copied().unwrap_or(0) } else { 0 }
    }

    /// As a count: 0 means 1.
    fn count(&self, n: usize) -> usize {
        usize::from(self.arg(n)).max(1)
    }

    fn is_part(&self, n: usize) -> bool {
        n < self.len && n < MAX_ARGS && self.parts >> n & 1 != 0
    }

    fn push(&mut self, b: u8) {
        match b {
            b'0'..=b'9' => {
                if let Some(a) = self.args.get_mut(self.len - 1) {
                    *a = a.saturating_mul(10).saturating_add(u16::from(b - b'0'));
                }
            }
            // More than fit are read and left out.
            b';' | b':' if self.len <= MAX_ARGS => {
                if b == b':' && self.len < MAX_ARGS {
                    self.parts |= 1 << self.len;
                }
                self.len += 1;
            }
            b';' | b':' => {}
            _ => self.mark = b,
        }
    }
}

pub struct Vt<'p, P> {
    board: &'p mut P,
    screen: &'p Screen,
    c: Cursor,
    saved: Cursor,
    /// The scrolling region's first and last row.
    region: (usize, usize),
    wrap: bool,
    insert: bool,
    visible: bool,
    other: bool,
    state: State,
    csi: Csi,
    /// The character that is coming, and the last one for REP.
    code: u32,
    last: u32,
    answers: [u8; 32],
    answers_len: usize,
    /// They came since the board last slept.
    fresh: bool,
    /// Of an OSC string: which it is (`NO_TITLE`: none that sets a title),
    /// and the place of the title's next character, once it has begun.
    #[cfg(feature = "graphics")]
    osc: (u16, Option<usize>),
}

#[cfg(feature = "graphics")]
const NO_TITLE: u16 = u16::MAX;

impl<'p, P: Platform> Vt<'p, P> {
    pub fn new(board: &'p mut P, screen: &'p Screen) -> Self {
        let mut vt = Vt {
            board,
            screen,
            c: Cursor::HOME,
            saved: Cursor::HOME,
            region: (0, HEIGHT - 1),
            wrap: true,
            insert: false,
            visible: true,
            other: false,
            state: State::Ground,
            csi: Csi::NEW,
            code: 0,
            last: 0,
            answers: [0; 32],
            answers_len: 0,
            fresh: false,
            #[cfg(feature = "graphics")]
            osc: (NO_TITLE, None),
        };
        vt.reset();
        vt.show_cursor();
        vt
    }

    /// RIS.
    fn reset(&mut self) {
        self.soft_reset();
        (self.c, self.other) = (Cursor::HOME, false);
        self.clear(0..HEIGHT);
    }

    /// DECSTR: the modes, not the text, nor the cursor's place.
    fn soft_reset(&mut self) {
        let Cursor { row, column, .. } = self.c;
        self.c = Cursor { row, column, ..Cursor::HOME };
        self.saved = Cursor::HOME;
        self.region = (0, HEIGHT - 1);
        (self.wrap, self.insert, self.visible) = (true, false, true);
    }

    fn show_cursor(&mut self) {
        let at = (self.c.row * 256 + self.c.column) as u32;
        self.screen.cursor.store(if self.visible { at } else { HIDDEN }, Relaxed);
    }

    // --- The text ---------------------------------------------------------

    fn feed(&mut self, b: u8) {
        match (self.state, b) {
            // ESC, CAN and SUB end whatever was going on.
            (_, 0x1b) => self.state = State::Escape,
            (_, 0x18 | 0x1a) => self.state = State::Ground,
            (State::Text, 7) => self.state = State::Ground,
            #[cfg(feature = "graphics")]
            (State::Text, _) => self.title(b),
            #[cfg(not(feature = "graphics"))]
            (State::Text, _) => {}
            // Control characters work inside a sequence, too.
            (state, 0..=0x1f) => {
                if matches!(state, State::Utf8(_)) {
                    self.state = State::Ground;
                    self.put(0xfffd);
                }
                self.control(b);
            }
            (_, 0x7f) => {}
            (State::Ground, 0x20..=0x7e) => self.put(b.into()),
            (State::Utf8(left), 0x80..=0xbf) => {
                self.code = self.code << 6 | u32::from(b & 0x3f);
                if left > 1 {
                    self.state = State::Utf8(left - 1);
                } else {
                    self.state = State::Ground;
                    self.put(self.code);
                }
            }
            (State::Ground | State::Utf8(_), _) => {
                if self.state != State::Ground {
                    // One cut short.
                    self.put(0xfffd);
                }
                self.state = State::Ground;
                let (left, bits) = match b {
                    0xc2..=0xdf => (1, 0x1f),
                    0xe0..=0xef => (2, 0x0f),
                    0xf0..=0xf4 => (3, 0x07),
                    0x20..=0x7e => return self.put(b.into()),
                    _ => return self.put(0xfffd),
                };
                (self.state, self.code) = (State::Utf8(left), u32::from(b & bits));
            }
            (State::Escape, _) => self.escape(b),
            (State::Intermediate(kind), _) => {
                if b >= 0x30 {
                    self.state = State::Ground;
                    self.designate(kind, b);
                }
            }
            (State::Csi, 0x40..=0x7e) => {
                self.state = State::Ground;
                self.sequence(b);
            }
            (State::Csi, 0x20..=0x3f) => self.csi.push(b),
            (State::Csi, _) => {}
        }
    }

    /// A byte of `ESC ] 0 ; title` (or 2), which goes up to the title bar.
    #[cfg(feature = "graphics")]
    fn title(&mut self, b: u8) {
        let next = match (self.osc, b) {
            ((NO_TITLE, _), _) => return,
            ((n, None), b'0'..=b'9') => {
                self.osc.0 = n.saturating_mul(10).saturating_add(u16::from(b - b'0'));
                return;
            }
            ((0 | 2, None), b';') => {
                self.screen.set_title(" ");
                self.osc.1 = Some(0);
                return;
            }
            ((_, None), _) => {
                self.osc.0 = NO_TITLE;
                return;
            }
            ((_, Some(next)), _) => next,
        };
        // UTF-8; a character shows once its last byte has come. What is not
        // UTF-8 shows as something, or not at all.
        self.code = match b {
            0..=0x1f => return,
            0x20..=0x7f => b.into(),
            0x80..=0xbf => (self.code << 6 | u32::from(b & 0x3f)) & 0x1f_ffff,
            0xc0..=0xdf => u32::from(b & 0x1f),
            0xe0..=0xef => u32::from(b & 0x0f),
            _ => u32::from(b & 7),
        };
        if b >= 0xc0 {
            self.osc.1 = Some(next + 1);
            return;
        }
        let next = if b < 0x80 { next + 1 } else { next };
        self.screen.title_char(next - 1, self.code);
        self.osc.1 = Some(next);
    }

    /// A character at the cursor.
    fn put(&mut self, code: u32) {
        let code = match code {
            0x60..=0x7e if self.c.drawing[usize::from(self.c.shifted)] => {
                DRAWING[code as usize - 0x60].into()
            }
            _ => code,
        };
        let wide = width(code);
        if wide == 0 {
            return;
        }
        if self.c.full || self.c.column + wide > COLUMNS {
            if self.wrap {
                self.c.column = 0;
                self.line_feed();
            } else {
                self.c.column = COLUMNS - wide;
            }
            self.c.full = false;
        }
        if self.insert {
            self.shift_right(wide);
        }
        let (fg, bg) = self.c.pen.colours();
        let shown = if wide == 1 { glyph(code) } else { 0 };
        let Cursor { row, column, .. } = self.c;
        self.screen.set(row, column, cell(shown, fg, bg), self.c.pen.under);
        if wide > 1 {
            self.screen.set(row, column + 1, cell(SPACE, fg, bg), self.c.pen.under);
        }
        self.last = code;
        self.c.column += wide;
        if self.c.column >= COLUMNS {
            self.c.column = COLUMNS - 1;
            self.c.full = self.wrap;
        }
    }

    fn control(&mut self, b: u8) {
        match b {
            8 => self.go(self.c.row, self.c.column.saturating_sub(1)),
            b'\t' => self.go(self.c.row, (self.c.column / 8 + 1) * 8),
            b'\n' | 0x0b | 0x0c => self.line_feed(),
            b'\r' => self.go(self.c.row, 0),
            0x0e => self.c.shifted = true,
            0x0f => self.c.shifted = false,
            _ => {}
        }
    }

    fn escape(&mut self, b: u8) {
        self.state = State::Ground;
        match b {
            b'[' => (self.state, self.csi) = (State::Csi, Csi::NEW),
            b']' | b'P' | b'_' | b'^' | b'X' => {
                self.state = State::Text;
                #[cfg(feature = "graphics")]
                {
                    self.osc = (if b == b']' { 0 } else { NO_TITLE }, None);
                }
            }
            0x20..=0x2f => self.state = State::Intermediate(b),
            b'7' => self.saved = self.c,
            b'8' => self.c = self.saved,
            b'D' => self.line_feed(),
            b'E' => {
                self.c.column = 0;
                self.line_feed();
            }
            b'M' => {
                self.c.full = false;
                if self.c.row == self.region.0 {
                    self.scroll(self.region, 1, true);
                } else {
                    self.c.row = self.c.row.saturating_sub(1);
                }
            }
            b'c' => self.reset(),
            _ => {}
        }
    }

    /// `ESC <kind> <set>`.
    fn designate(&mut self, kind: u8, set: u8) {
        match kind {
            b'(' => self.c.drawing[0] = set == b'0',
            b')' => self.c.drawing[1] = set == b'0',
            // DECALN.
            b'#' if set == b'8' => {
                (self.region, self.c) =
                    ((0, HEIGHT - 1), Cursor { pen: self.c.pen, ..Cursor::HOME });
                for row in 0..HEIGHT {
                    self.screen.blank(row, 0..COLUMNS, cell(glyph(u32::from(b'E')), TEXT, 0));
                }
            }
            _ => {}
        }
    }

    // --- The cursor and the rows --------------------------------------------

    fn go(&mut self, row: usize, column: usize) {
        (self.c.row, self.c.column) = (row.min(HEIGHT - 1), column.min(COLUMNS - 1));
        self.c.full = false;
    }

    /// A row as programs number them: within the region in origin mode.
    fn go_from(&mut self, row: usize, column: usize) {
        if self.c.origin {
            self.go((self.region.0 + row).min(self.region.1), column);
        } else {
            self.go(row, column);
        }
    }

    /// Up or down; the region's edge stops one that is inside.
    fn go_by(&mut self, rows: usize, down: bool) {
        let (top, bottom) = self.region;
        let row = self.c.row;
        let to = if down {
            (row + rows).min(if row <= bottom { bottom } else { HEIGHT - 1 })
        } else {
            row.saturating_sub(rows).max(if row >= top { top } else { 0 })
        };
        self.go(to, self.c.column);
    }

    fn line_feed(&mut self) {
        self.c.full = false;
        if self.c.row == self.region.1 {
            self.scroll(self.region, 1, false);
        } else {
            self.c.row = (self.c.row + 1).min(HEIGHT - 1);
        }
    }

    /// The rows from `from` to `to` move by `by`, up or down.
    fn scroll(&mut self, (from, to): (usize, usize), by: usize, down: bool) {
        let rows = to.saturating_sub(from) + 1;
        let by = by.min(rows);
        for n in 0..rows - by {
            if down {
                self.screen.copy_row(to - by - n, to - n);
            } else {
                self.screen.copy_row(from + by + n, from + n);
            }
        }
        if down { self.clear(from..from + by) } else { self.clear(to + 1 - by..to + 1) }
    }

    fn clear(&mut self, rows: core::ops::Range<usize>) {
        for row in rows {
            self.screen.blank(row, 0..COLUMNS, self.c.pen.blank());
        }
    }

    fn shift_right(&mut self, by: usize) {
        let Cursor { row, column, .. } = self.c;
        let by = by.min(COLUMNS - column);
        for to in (column + by..COLUMNS).rev() {
            self.screen.copy((row, to - by), (row, to));
        }
        self.screen.blank(row, column..column + by, self.c.pen.blank());
    }

    // --- Control sequences ----------------------------------------------------

    fn sequence(&mut self, end: u8) {
        let csi = self.csi;
        let n = csi.count(0);
        let Cursor { row, column, .. } = self.c;
        let blank = self.c.pen.blank();
        match (csi.mark, end) {
            (0, b'A') => self.go_by(n, false),
            (0, b'B' | b'e') => self.go_by(n, true),
            (0, b'C' | b'a') => self.go(row, column + n),
            (0, b'D') => self.go(row, column.saturating_sub(n)),
            (0, b'E') => {
                self.go_by(n, true);
                self.c.column = 0;
            }
            (0, b'F') => {
                self.go_by(n, false);
                self.c.column = 0;
            }
            (0, b'G' | b'`') => self.go(row, n - 1),
            (0, b'H' | b'f') => self.go_from(n - 1, csi.count(1) - 1),
            (0, b'd') => self.go_from(n - 1, column),
            (0, b'I') => self.go(row, (column / 8 + n) * 8),
            (0, b'Z') => self.go(row, (column.div_ceil(8).saturating_sub(n)) * 8),
            (0 | b'?', b'J') => {
                self.c.full = false;
                match csi.arg(0) {
                    0 => {
                        self.screen.blank(row, column..COLUMNS, blank);
                        self.clear(row + 1..HEIGHT);
                    }
                    1 => {
                        self.clear(0..row);
                        self.screen.blank(row, 0..column + 1, blank);
                    }
                    2 => self.clear(0..HEIGHT),
                    _ => {}
                }
            }
            (0 | b'?', b'K') => {
                self.c.full = false;
                match csi.arg(0) {
                    0 => self.screen.blank(row, column..COLUMNS, blank),
                    1 => self.screen.blank(row, 0..column + 1, blank),
                    2 => self.screen.blank(row, 0..COLUMNS, blank),
                    _ => {}
                }
            }
            (0, b'L' | b'M') => {
                let (top, bottom) = self.region;
                if (top..=bottom).contains(&row) {
                    self.scroll((row, bottom), n, end == b'L');
                    self.go(row, 0);
                }
            }
            (0, b'S') => self.scroll(self.region, n, false),
            // With more arguments it is about the mouse.
            (0, b'T') if csi.len == 1 => self.scroll(self.region, n, true),
            (0, b'@') => {
                self.c.full = false;
                self.shift_right(n);
            }
            (0, b'P') => {
                self.c.full = false;
                let n = n.min(COLUMNS - column);
                for to in column..COLUMNS - n {
                    self.screen.copy((row, to + n), (row, to));
                }
                self.screen.blank(row, COLUMNS - n..COLUMNS, blank);
            }
            (0, b'X') => {
                self.c.full = false;
                self.screen.blank(row, column..COLUMNS.min(column + n), blank);
            }
            (0, b'b') if self.last != 0 => {
                for _ in 0..n.min(COLUMNS * HEIGHT) {
                    self.put(self.last);
                }
            }
            (0, b'm') => self.pen(&csi),
            (0, b'r') => {
                let last = if csi.arg(1) == 0 { HEIGHT } else { csi.count(1).min(HEIGHT) };
                if n < last {
                    self.region = (n - 1, last - 1);
                    self.go_from(0, 0);
                }
            }
            (0, b's') if csi.len == 1 => self.saved = self.c,
            (0, b'u') => self.c = self.saved,
            (0, b'c') => self.answer(b"\x1b[?62;22c"),
            (b'>', b'c') => self.answer(b"\x1b[>1;10;0c"),
            (0, b'n') => match csi.arg(0) {
                5 => self.answer(b"\x1b[0n"),
                6 => self.say_place(),
                _ => {}
            },
            (0, b'h' | b'l') => {
                for i in 0..csi.len.min(MAX_ARGS) {
                    if csi.arg(i) == 4 {
                        self.insert = end == b'h';
                    }
                }
            }
            (b'?', b'h' | b'l') => {
                for i in 0..csi.len.min(MAX_ARGS) {
                    self.mode(csi.arg(i), end == b'h');
                }
            }
            (b'!', b'p') => self.soft_reset(),
            _ => {}
        }
    }

    fn mode(&mut self, mode: u16, on: bool) {
        match mode {
            6 => {
                self.c.origin = on;
                self.go_from(0, 0);
            }
            7 => {
                self.wrap = on;
                self.c.full &= on;
            }
            25 => self.visible = on,
            1048 if on => self.saved = self.c,
            1048 => self.c = self.saved,
            47 | 1047 | 1049 => {
                if mode == 1049 && on {
                    self.saved = self.c;
                }
                if on != self.other {
                    self.other = on;
                    self.clear(0..HEIGHT);
                }
                if mode == 1049 && !on {
                    self.c = self.saved;
                }
            }
            _ => {}
        }
    }

    /// SGR.
    fn pen(&mut self, csi: &Csi) {
        let pen = &mut self.c.pen;
        let mut i = 0;
        while i < csi.len.min(MAX_ARGS) {
            let code = csi.arg(i);
            i += 1;
            // Its parts after colons.
            let from = i;
            while csi.is_part(i) {
                i += 1;
            }
            let parts = i - from;
            match code {
                0 => *pen = Pen::PLAIN,
                1 => pen.bold = true,
                2 => pen.faint = true,
                4 => pen.under = parts == 0 || csi.arg(from) != 0,
                21 => pen.under = true,
                7 => pen.reverse = true,
                8 => pen.hidden = true,
                22 => (pen.bold, pen.faint) = (false, false),
                24 => pen.under = false,
                27 => pen.reverse = false,
                28 => pen.hidden = false,
                30..=37 => pen.fg = Colour::Basic((code - 30) as u8),
                39 => pen.fg = Colour::Default,
                40..=47 => pen.bg = Colour::Basic((code - 40) as u8),
                49 => pen.bg = Colour::Default,
                90..=97 => pen.fg = Colour::Basic((code - 82) as u8),
                100..=107 => pen.bg = Colour::Basic((code - 92) as u8),
                // 5, n or 2, r, g, b; after colons there may be a colour
                // space before r. 58 is the underline's own.
                38 | 48 | 58 => {
                    let at = |n: usize| csi.arg(n);
                    let colour = match (at(from), parts) {
                        (5, 0) => {
                            i += 2;
                            Colour::of_256(at(from + 1))
                        }
                        (2, 0) => {
                            i += 4;
                            Colour::Rgb(rgb(at(from + 1), at(from + 2), at(from + 3)))
                        }
                        (5, 2..) => Colour::of_256(at(from + 1)),
                        (2, 4..) => {
                            let r = if parts == 4 { from + 1 } else { from + 2 };
                            Colour::Rgb(rgb(at(r), at(r + 1), at(r + 2)))
                        }
                        _ => continue,
                    };
                    match code {
                        38 => pen.fg = colour,
                        48 => pen.bg = colour,
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }

    // --- Answers ----------------------------------------------------------------

    /// For the program to read, unless a terminal answers it; one that
    /// does not fit is lost, as nobody reads.
    fn answer(&mut self, text: &[u8]) {
        if self.board.answers() {
            return;
        }
        let end = self.answers_len + text.len();
        if let Some(to) = self.answers.get_mut(self.answers_len..end) {
            to.copy_from_slice(text);
            (self.answers_len, self.fresh) = (end, true);
        }
    }

    fn say_place(&mut self) {
        let top = if self.c.origin { self.region.0 } else { 0 };
        let mut text = *b"\x1b[00;00R";
        for (at, n) in [(2, self.c.row.saturating_sub(top) + 1), (5, self.c.column + 1)] {
            text[at] += (n / 10) as u8;
            text[at + 1] += (n % 10) as u8;
        }
        self.answer(&text);
    }
}

impl<P: Platform> Platform for Vt<'_, P> {
    fn now(&mut self) -> u64 {
        self.board.now()
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.feed(b);
        }
        self.show_cursor();
        self.board.write(bytes);
    }

    /// Only the log that stays off the terminal comes here.
    fn log(&mut self, bytes: &[u8]) {
        self.board.log(bytes);
    }

    fn idle(&mut self, until: Option<u64>) {
        if !core::mem::take(&mut self.fresh) {
            self.board.idle(until);
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> usize {
        if self.answers_len > 0 {
            let n = self.answers_len.min(buf.len());
            buf[..n].copy_from_slice(&self.answers[..n]);
            self.answers.copy_within(n.., 0);
            self.answers_len -= n;
            return n;
        }
        self.board.read(buf)
    }

    fn read_ahead(&mut self, buf: &mut [u8]) -> usize {
        self.board.read_ahead(buf)
    }

    fn awaited(&mut self) {
        self.board.awaited();
    }

    fn stopped(&mut self) -> bool {
        self.board.stopped()
    }

    fn answers(&mut self) -> bool {
        true
    }

    fn memory(&mut self, name: &str, used: usize, total: usize) {
        self.board.memory(name, used, total);
    }

    fn notice(&mut self, seen: &mut u32, text: &mut [u8]) -> Option<usize> {
        self.board.notice(seen, text)
    }

    fn screen(&mut self) -> Option<&'static Screen> {
        self.board.screen()
    }

    fn tiles<'a>(&mut self, page: &'a mut Page) -> Option<&'a TilePage> {
        self.board.tiles(page)
    }

    fn untile(&mut self) {
        self.board.untile();
    }

    fn status(&mut self, text: &str) -> bool {
        if self.screen.has_picture()
            && let Some(p) = Picture::of(self.screen)
        {
            p.status(text);
            return true;
        }
        false
    }
}
