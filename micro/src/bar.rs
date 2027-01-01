//! The status bar: the free RAM, always on the terminal's last row.
//!
//! `Bar` is a `Platform` around the board's: the program's output passes
//! through it unchanged, and the bar is drawn between two pieces of it.
//! Programs have the rows above (`ROWS`), kept apart by the terminal's
//! scrolling region (DECSTBM). The bar never splits an escape sequence or
//! a UTF-8 character of the program's, and puts the cursor back with
//! DECSC/DECRC; the terminal has one place to save it, so while a program
//! keeps its own cursor there the bar waits. The last row is not the
//! program's: a region that takes it in is set again without it, and a
//! cursor sent there goes to the row above, as on a terminal of `ROWS`.
//!
//! Named limits: a program that restores one saved cursor twice may find
//! the bar's the second time; a line feed or a cursor-down below a region
//! of the program's own can reach the last row; the 8-bit controls (C1)
//! are not followed.
//!
//! What the board has to tell the person (`Platform::notice`: six digits
//! to type, say) takes the place of the gauge and of the program's name,
//! never the free RAM's.
//!
//! What it says is exact: free is the page frames nobody holds, and the
//! rest of the board's RAM is the kernel's and the program's.

use crate::gfx::TilePage;
use crate::kernel::Platform;
use crate::mem::{PAGE, Page};
use crate::vt::Screen;
use crate::{COLUMNS, ROWS};
use core::fmt::{self, Write};

/// At most four bars a second (100 ns): a serial line at 115200 baud
/// takes 10 ms for one.
const INTERVAL: u64 = 2_500_000;
const GAUGE: usize = 20;
/// The longest notice: the row but for its last column and " FREE RAM 100 KB
/// of 520 KB | ".
const NOTICE: usize = COLUMNS - 1 - 29;

/// Where the program's output stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Text {
    Ground,
    /// Inside a UTF-8 character: bytes still to come.
    Utf8(u8),
    Escape,
    /// `ESC (` and the like, to a byte that is no intermediate one.
    Intermediate {
        hash: bool,
    },
    /// `ESC [`: its parameters in `Bar::csi`.
    Csi,
    /// `ESC ]` and other strings, to `ESC \` (`osc`: or to BEL).
    Str {
        osc: bool,
    },
}

/// A control sequence's parameters as far as the bar needs them.
#[derive(Clone, Copy, Default)]
struct Csi {
    /// The first two (0: left out), and which is being read.
    args: [u16; 2],
    at: usize,
    /// The one being read.
    arg: u16,
    /// `?`, `!` and the like (0: none).
    mark: u8,
    any: bool,
    /// Among them: a screen buffer's mode, the saved cursor's.
    screen: bool,
    cursor: bool,
}

impl Csi {
    fn end_arg(&mut self) {
        if let Some(a) = self.args.get_mut(self.at) {
            *a = self.arg;
        }
        self.screen |= matches!(self.arg, 3 | 47 | 1047 | 1049);
        self.cursor |= self.arg == 1048;
        self.at = self.at.saturating_add(1);
        self.arg = 0;
    }
}

/// What the program's output did to the last row, to be put right.
#[derive(Clone, Copy)]
enum Repair {
    /// The scrolling region from this row on reached it.
    Region(u16),
    /// The region is gone, the cursor where it was.
    Reset,
    /// The cursor is there, to be in this column.
    Cursor(u16),
    /// The same, in the column it has.
    Row,
}

pub struct Bar<'p, P> {
    board: &'p mut P,
    text: Text,
    csi: Csi,
    /// The program holds the terminal's saved cursor.
    saved: bool,
    /// The board's RAM in KiB, and what the program and the pool are.
    ram: usize,
    used: usize,
    total: usize,
    name: [u8; 16],
    /// The bar on the screen is not the current one.
    stale: bool,
    /// The program's output removed it.
    gone: bool,
    drawn: u64,
    /// The board's notice, its length, and which one it is.
    notice: [u8; NOTICE],
    notice_len: usize,
    seen: u32,
    /// The kernel's lines go to the board's log, not through the terminal.
    apart: bool,
}

impl<'p, P: Platform> Bar<'p, P> {
    /// Clears the terminal and takes its last row. `ram`: the board's, in
    /// KiB.
    pub fn new(board: &'p mut P, ram: usize) -> Self {
        let mut bar = Bar {
            board,
            text: Text::Ground,
            csi: Csi::default(),
            saved: false,
            ram,
            used: 0,
            total: 0,
            name: [b' '; 16],
            stale: false,
            gone: false,
            drawn: 0,
            notice: [0; NOTICE],
            notice_len: 0,
            seen: 0,
            apart: false,
        };
        bar.board.write(b"\x1b[0m\x1b[2J");
        bar.region();
        bar
    }

    /// The kernel's lines stay off the terminal: the board has a log.
    pub fn log_apart(mut self) -> Self {
        self.apart = true;
        self
    }

    /// The scrolling region without the last row; the cursor goes home, as
    /// it does whenever a region is set.
    fn region(&mut self) {
        let _ = write!(Out(&mut *self.board), "\x1b[1;{ROWS}r");
    }

    /// A program has ended: whatever it left open or set must not outlive
    /// it (a string without its end, a saved cursor, a region, a mode).
    pub fn settle(&mut self) {
        // Its ESC ends any sequence and string; DECSTR, the modes.
        self.board.write(b"\x1b[!p\x1b[0m");
        self.repair(Repair::Reset);
        (self.text, self.saved, self.gone) = (Text::Ground, false, true);
    }

    fn repair(&mut self, what: Repair) {
        let mut out = Out(&mut *self.board);
        let _ = match what {
            Repair::Region(top) => {
                let top = if usize::from(top) < ROWS { top.max(1) } else { 1 };
                write!(out, "\x1b[{top};{ROWS}r")
            }
            Repair::Reset => write!(out, "\x1b7\x1b[1;{ROWS}r\x1b8"),
            Repair::Cursor(column) => write!(out, "\x1b[{ROWS};{}H", column.max(1)),
            Repair::Row => write!(out, "\x1b[{ROWS}d"),
        };
    }

    /// Follows one byte of the program's output: what to put right after
    /// it.
    fn follow(&mut self, b: u8) -> Option<Repair> {
        // ESC, CAN and SUB end whatever was going on.
        if matches!(b, 0x1b | 0x18 | 0x1a) {
            self.text = if b == 0x1b { Text::Escape } else { Text::Ground };
            return None;
        }
        let ground = match b {
            0xc0..=0xdf => Text::Utf8(1),
            0xe0..=0xef => Text::Utf8(2),
            0xf0..=0xf7 => Text::Utf8(3),
            _ => Text::Ground,
        };
        let mut repair = None;
        self.text = match self.text {
            Text::Utf8(n) if b & 0xc0 == 0x80 => {
                if n > 1 {
                    Text::Utf8(n - 1)
                } else {
                    Text::Ground
                }
            }
            // A character cut short: this byte begins another.
            Text::Ground | Text::Utf8(_) => ground,
            // The terminal acts on control characters inside a sequence.
            Text::Escape | Text::Intermediate { .. } | Text::Csi if b < 0x20 => self.text,
            Text::Escape => match b {
                b'[' => {
                    self.csi = Csi::default();
                    Text::Csi
                }
                b']' | b'P' | b'_' | b'^' | b'X' => Text::Str { osc: b == b']' },
                0x20..=0x2f => Text::Intermediate { hash: b == b'#' },
                b'7' | b'8' => {
                    self.saved = b == b'7';
                    Text::Ground
                }
                b'c' => {
                    // Reset: the screen, the region and the saved cursor
                    // are gone.
                    (self.saved, self.gone) = (false, true);
                    repair = Some(Repair::Region(1));
                    Text::Ground
                }
                _ => Text::Ground,
            },
            Text::Intermediate { .. } if (0x20..=0x2f).contains(&b) => {
                Text::Intermediate { hash: false }
            }
            Text::Intermediate { hash } => {
                if hash && b == b'8' {
                    // DECALN: the screen full of E, the region gone.
                    self.gone = true;
                    repair = Some(Repair::Region(1));
                }
                Text::Ground
            }
            Text::Csi if !(0x40..=0x7e).contains(&b) => {
                let c = &mut self.csi;
                c.any = true;
                match b {
                    b'0'..=b'9' => {
                        c.arg = c.arg.saturating_mul(10).saturating_add(u16::from(b - b'0'));
                    }
                    b';' | b':' => c.end_arg(),
                    _ => c.mark = b,
                }
                Text::Csi
            }
            Text::Csi => {
                self.csi.end_arg();
                repair = self.control(b);
                Text::Ground
            }
            Text::Str { osc: true } if b == 7 => Text::Ground,
            Text::Str { .. } => self.text,
        };
        repair
    }

    /// The control sequence in `csi`, which ends with `b`.
    fn control(&mut self, b: u8) -> Option<Repair> {
        let Csi { args: [first, second], mark, any, screen, cursor, .. } = self.csi;
        let below = |row: u16| usize::from(row) > ROWS;
        match (mark, b) {
            (0, b's') if !any => self.saved = true,
            (0, b'u') if !any => self.saved = false,
            (0 | b'?', b'J') => self.gone |= first != 1,
            (b'?', b'h' | b'l') => {
                self.gone |= screen;
                if cursor {
                    self.saved = b == b'h';
                }
            }
            (0, b'r') if second == 0 || below(second) => return Some(Repair::Region(first)),
            (0, b'H' | b'f') if below(first) => return Some(Repair::Cursor(second)),
            (0, b'd') if below(first) => return Some(Repair::Row),
            // DECSTR takes the region and the saved cursor away.
            (b'!', b'p') => {
                self.saved = false;
                return Some(Repair::Reset);
            }
            _ => {}
        }
        None
    }

    /// Whether the bar must and can be drawn; then, from when on.
    fn due(&self) -> Option<u64> {
        let wanted = self.stale || self.gone;
        let can = self.total != 0 && self.text == Text::Ground && !self.saved;
        let first = self.drawn == 0;
        (wanted && can).then(|| if first { 0 } else { self.drawn.saturating_add(INTERVAL) })
    }

    fn draw(&mut self, now: u64) {
        let kib = |pages: usize| pages * PAGE / 1024;
        let free = kib(self.total - self.used);
        let full = (self.ram.saturating_sub(free) * GAUGE).div_ceil(self.ram.max(1)).min(GAUGE);
        // The text in a fixed width, so that it covers the row but for its
        // last column.
        let mut row = Row { text: [b' '; COLUMNS - 1], len: 0 };
        let name = core::str::from_utf8(&self.name).unwrap_or("").trim_end();
        let _ = write!(row, " FREE RAM {free} KB of {} KB ", self.ram);
        let notice = core::str::from_utf8(&self.notice[..self.notice_len]).unwrap_or("");
        if notice.is_empty() {
            for i in 0..GAUGE + 2 {
                let _ = row.write_str(match i {
                    0 => "[",
                    i if i > GAUGE => "]",
                    i if i <= full => "#",
                    _ => ".",
                });
            }
            // Between the programs there is none.
            if !name.is_empty() {
                let _ = write!(row, " {name} uses {} KB", kib(self.used));
            }
        } else {
            let _ = write!(row, "| {notice}");
        }
        let text = core::str::from_utf8(&row.text).unwrap_or("");
        (self.stale, self.gone, self.drawn) = (false, false, now);
        if self.board.status(text) {
            return;
        }
        let last = ROWS + 1;
        // Some terminals scroll once their last column is written. So the
        // text goes one column to the left, and the space before it is put
        // in then, which pushes the row's end into that column.
        let rest = text.get(1..).unwrap_or("");
        // Absolute rows and plain letters, whatever the program has set
        // (DECOM, its character sets): DECRC puts that back too.
        let _ = write!(
            Out(&mut *self.board),
            "\x1b7\x1b[?6l\x0f\x1b(B\x1b[{last};1H\x1b[0;7m{rest} \x1b[{last};1H\x1b[@ \x1b[0m\x1b8"
        );
    }
}

impl<P: Platform> Platform for Bar<'_, P> {
    fn now(&mut self) -> u64 {
        self.board.now()
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut from = 0;
        for (i, &b) in bytes.iter().enumerate() {
            if let Some(what) = self.follow(b) {
                self.board.write(&bytes[from..=i]);
                from = i + 1;
                self.repair(what);
            }
        }
        self.board.write(&bytes[from..]);
    }

    fn log(&mut self, bytes: &[u8]) {
        if self.apart {
            self.board.log(bytes);
        } else {
            self.write(bytes);
        }
    }

    /// Draws what is not on the screen yet, or sleeps only until it may.
    fn idle(&mut self, until: Option<u64>) {
        if let Some(len) = self.board.notice(&mut self.seen, &mut self.notice) {
            self.notice_len = len.min(NOTICE);
            self.stale = true;
        }
        let Some(due) = self.due() else { return self.board.idle(until) };
        let now = self.board.now();
        if now >= due {
            self.draw(now);
            self.board.idle(until);
        } else {
            self.board.idle(Some(until.map_or(due, |u| u.min(due))));
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> usize {
        self.board.read(buf)
    }

    fn read_ahead(&mut self, buf: &mut [u8]) -> usize {
        self.board.read_ahead(buf)
    }

    fn awaited(&mut self) {
        self.board.awaited();
    }

    fn answers(&mut self) -> bool {
        self.board.answers()
    }

    fn stopped(&mut self) -> bool {
        self.board.stopped()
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

    fn memory(&mut self, name: &str, used: usize, total: usize) {
        let mut short = [b' '; 16];
        for (to, from) in short.iter_mut().zip(name.bytes().filter(u8::is_ascii_graphic)) {
            *to = from;
        }
        if (used, total, short) != (self.used, self.total, self.name) {
            (self.used, self.total, self.name) = (used.min(total), total, short);
            self.stale = true;
        }
        if let Some(due) = self.due() {
            let now = self.board.now();
            if now >= due {
                self.draw(now);
            }
        }
    }
}

struct Out<'p, P>(&'p mut P);

impl<P: Platform> Write for Out<'_, P> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.write(s.as_bytes());
        Ok(())
    }
}

struct Row {
    text: [u8; COLUMNS - 1],
    len: usize,
}

impl Write for Row {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            *self.text.get_mut(self.len).ok_or(fmt::Error)? = b;
            self.len += 1;
        }
        Ok(())
    }
}
