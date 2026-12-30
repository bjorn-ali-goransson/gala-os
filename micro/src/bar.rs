//! The status bar: the free RAM, always on the terminal's last row.
//!
//! `Bar` is a `Platform` around the board's: the program's output passes
//! through it unchanged, and the bar is drawn between two pieces of it.
//! Programs have the rows above (`ROWS`), kept apart by the terminal's
//! scrolling region (DECSTBM). The bar never splits an escape sequence or
//! a UTF-8 character of the program's, and puts the cursor back with
//! DECSC/DECRC; the terminal has one place to save it, so while a program
//! keeps its own cursor there the bar waits.
//!
//! What it says is exact: free is the page frames nobody holds, and the
//! rest of the board's RAM is the kernel's and the program's.

use crate::kernel::Platform;
use crate::mem::PAGE;
use crate::{COLUMNS, ROWS};
use core::fmt::{self, Write};

/// At most four bars a second (100 ns): a serial line at 115200 baud
/// takes 10 ms for one.
const INTERVAL: u64 = 2_500_000;
const GAUGE: usize = 20;

/// Where the program's output stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Text {
    Ground,
    /// Inside a UTF-8 character: bytes still to come.
    Utf8(u8),
    Escape,
    /// `ESC (` and the like: one more byte.
    Charset,
    /// `ESC [`: parameters seen or not.
    Csi {
        empty: bool,
    },
    /// `ESC ]` and other strings, to BEL or `ESC \`.
    Str,
    StrEscape,
}

pub struct Bar<'p, P> {
    board: &'p mut P,
    text: Text,
    /// The program holds the terminal's saved cursor.
    saved: bool,
    /// The board's RAM in KiB, and what the program and the pool are.
    ram: usize,
    used: usize,
    total: usize,
    name: [u8; 16],
    /// The bar on the screen is not the current one.
    stale: bool,
    /// The program's output removed it: draw at the next chance.
    gone: bool,
    drawn: u64,
}

impl<'p, P: Platform> Bar<'p, P> {
    /// Clears the terminal and takes its last row. `ram`: the board's, in
    /// KiB.
    pub fn new(board: &'p mut P, ram: usize) -> Self {
        let mut bar = Bar {
            board,
            text: Text::Ground,
            saved: false,
            ram,
            used: 0,
            total: 0,
            name: [b' '; 16],
            stale: false,
            gone: false,
            drawn: 0,
        };
        bar.board.write(b"\x1b[0m\x1b[2J");
        bar.region();
        bar
    }

    /// The scrolling region without the last row; the cursor goes home, as
    /// it does whenever a region is set.
    fn region(&mut self) {
        let _ = write!(Out(&mut *self.board), "\x1b[1;{ROWS}r");
    }

    /// Follows one byte of the program's output. True: after this byte the
    /// region must be set again.
    fn follow(&mut self, b: u8) -> bool {
        // ESC, CAN and SUB end whatever was going on.
        if b == 0x1b && self.text != Text::Str {
            self.text = Text::Escape;
            return false;
        }
        if matches!(b, 0x18 | 0x1a) {
            self.text = Text::Ground;
            return false;
        }
        self.text = match self.text {
            Text::Ground => match b {
                0xc0..=0xdf => Text::Utf8(1),
                0xe0..=0xef => Text::Utf8(2),
                0xf0..=0xf7 => Text::Utf8(3),
                _ => Text::Ground,
            },
            Text::Utf8(n) if n > 1 && b & 0xc0 == 0x80 => Text::Utf8(n - 1),
            Text::Utf8(_) => Text::Ground,
            Text::Escape => match b {
                b'[' => Text::Csi { empty: true },
                b']' | b'P' | b'_' | b'^' | b'X' => Text::Str,
                b'(' | b')' | b'*' | b'+' | b'#' | b'%' | b' ' => Text::Charset,
                _ => {
                    self.text = Text::Ground;
                    match b {
                        b'7' => self.saved = true,
                        b'8' => self.saved = false,
                        b'c' => {
                            // Reset: the screen, the region and the saved
                            // cursor are gone.
                            (self.saved, self.gone) = (false, true);
                            return true;
                        }
                        _ => {}
                    }
                    Text::Ground
                }
            },
            Text::Charset => Text::Ground,
            Text::Csi { .. } if !(0x40..=0x7e).contains(&b) => Text::Csi { empty: false },
            Text::Csi { empty } => {
                self.text = Text::Ground;
                match b {
                    b's' if empty => self.saved = true,
                    b'u' if empty => self.saved = false,
                    b'J' => self.gone = true,
                    // Another screen buffer, or back (?1049h, ?1049l).
                    b'h' | b'l' => self.gone = true,
                    b'r' if empty => return true,
                    _ => {}
                }
                Text::Ground
            }
            Text::Str if b == 7 => Text::Ground,
            Text::Str if b == 0x1b => Text::StrEscape,
            Text::Str | Text::StrEscape => Text::Str,
        };
        false
    }

    fn draw(&mut self, now: u64) {
        if self.total == 0 || self.text != Text::Ground || self.saved {
            return;
        }
        let kib = |pages: usize| pages * PAGE / 1024;
        let free = kib(self.total - self.used);
        let full = (self.ram.saturating_sub(free) * GAUGE).div_ceil(self.ram.max(1)).min(GAUGE);
        // The text in a fixed width, so that it covers the row but for its
        // last column (some terminals scroll there).
        let mut row = Row { text: [b' '; COLUMNS - 1], len: 0 };
        let name = core::str::from_utf8(&self.name).unwrap_or("").trim_end();
        let _ = write!(row, " FREE RAM {free} KB of {} KB [", self.ram);
        for i in 0..GAUGE {
            let _ = row.write_str(if i < full { "#" } else { "." });
        }
        let _ = write!(row, "] {name} uses {} KB", kib(self.used));
        let text = core::str::from_utf8(&row.text).unwrap_or("");
        let last = ROWS + 1;
        let _ = write!(Out(&mut *self.board), "\x1b7\x1b[{last};1H\x1b[0;7m{text}\x1b[0m\x1b8");
        (self.stale, self.gone, self.drawn) = (false, false, now);
    }
}

impl<P: Platform> Platform for Bar<'_, P> {
    fn now(&mut self) -> u64 {
        self.board.now()
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut from = 0;
        for (i, &b) in bytes.iter().enumerate() {
            if self.follow(b) {
                self.board.write(&bytes[from..=i]);
                from = i + 1;
                self.region();
            }
        }
        self.board.write(&bytes[from..]);
    }

    /// Draws first what is not on the screen yet: the board may sleep long.
    fn idle(&mut self, until: Option<u64>) {
        if self.stale || self.gone {
            let now = self.board.now();
            self.draw(now);
        }
        self.board.idle(until);
    }

    fn read(&mut self, buf: &mut [u8]) -> usize {
        self.board.read(buf)
    }

    fn awaited(&mut self) -> bool {
        self.board.awaited()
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
        if self.stale || self.gone {
            let now = self.board.now();
            if self.gone || self.drawn == 0 || now.saturating_sub(self.drawn) >= INTERVAL {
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
