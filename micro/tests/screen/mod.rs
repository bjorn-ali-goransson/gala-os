//! What a person sees: as much of a VT100 as BusyBox's vi uses, and a
//! board that shows its console on one.

use gala_micro::kernel::Platform;
use gala_micro::{COLUMNS, ROWS};

pub struct Screen {
    cells: Vec<Vec<char>>,
    pub at: (usize, usize),
    /// An escape sequence that has not ended.
    escape: Vec<u8>,
    /// Sequences it does not know: a test should not have any.
    pub unknown: Vec<String>,
}

impl Screen {
    pub fn new() -> Self {
        let cells = vec![vec![' '; COLUMNS]; ROWS];
        Screen { cells, at: (0, 0), escape: Vec::new(), unknown: Vec::new() }
    }

    pub fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            match b {
                _ if !self.escape.is_empty() || b == 0x1b => self.sequence(b),
                b'\r' => self.at.1 = 0,
                b'\n' if self.at.0 + 1 == ROWS => {
                    self.cells.remove(0);
                    self.cells.push(vec![' '; COLUMNS]);
                }
                b'\n' => self.at.0 += 1,
                8 => self.at.1 = self.at.1.saturating_sub(1),
                7 => {}
                b' '..=b'~' => {
                    self.cells[self.at.0][self.at.1] = b.into();
                    self.at.1 = (self.at.1 + 1).min(COLUMNS - 1);
                }
                _ => self.unknown.push(format!("byte {b:#x}")),
            }
        }
    }

    fn sequence(&mut self, b: u8) {
        self.escape.push(b);
        let done = match self.escape.as_slice() {
            [_] | [_, b'['] => false,
            [_, b'[', .., last] => (0x40..=0x7e).contains(last),
            _ => true,
        };
        if !done {
            return;
        }
        let text = String::from_utf8(std::mem::take(&mut self.escape)).unwrap();
        let arguments = text[1..].trim_start_matches('[').trim_end_matches(char::is_alphabetic);
        let n: Vec<usize> = arguments.split(';').map(|a| a.parse().unwrap_or(0)).collect();
        let n = |i: usize| n.get(i).copied().unwrap_or(0);
        let (row, column) = self.at;
        match text.as_bytes()[text.len() - 1] {
            b'H' => self.at = (n(0).clamp(1, ROWS) - 1, n(1).clamp(1, COLUMNS) - 1),
            b'K' if n(0) == 0 => self.cells[row][column..].fill(' '),
            b'J' if n(0) == 0 => {
                self.cells[row][column..].fill(' ');
                self.cells[row + 1..].iter_mut().for_each(|r| r.fill(' '));
            }
            b'h' | b'l' if arguments == "?1049" => {
                // The other screen: blank here either way.
                self.cells.iter_mut().for_each(|r| r.fill(' '));
            }
            b'm' => {}
            _ => self.unknown.push(format!("{text:?}")),
        }
    }

    /// The rows without what is blank at their ends, and at the bottom.
    pub fn text(&self) -> String {
        let row = |r: &Vec<char>| r.iter().collect::<String>().trim_end().to_string();
        self.cells.iter().map(row).collect::<Vec<_>>().join("\n").trim_end().to_string()
    }
}

/// A board with a screen, whose time passes a little with each look at the
/// clock and jumps over idle time: a run is the same every time.
pub struct Board {
    now: u64,
    pub screen: Screen,
    pub out: Vec<u8>,
    /// The screen each time a program came to wait for input.
    pub seen: Vec<String>,
    /// Types ^\ (SIGQUIT) when that many have been seen.
    pub quit_after: usize,
}

impl Board {
    pub fn new() -> Self {
        let (screen, seen) = (Screen::new(), Vec::new());
        Board { now: 0, screen, out: Vec::new(), seen, quit_after: usize::MAX }
    }
}

impl Platform for Board {
    fn now(&mut self) -> u64 {
        self.now += 10;
        self.now
    }
    fn write(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
        self.screen.write(bytes);
    }
    fn idle(&mut self, until: Option<u64>) {
        if self.seen.len() < self.quit_after {
            self.now = until.expect("the program waits for a key nobody types").max(self.now);
        }
    }
    fn read(&mut self, buf: &mut [u8]) -> usize {
        if self.seen.len() < self.quit_after {
            return 0;
        }
        self.quit_after = usize::MAX;
        buf[0] = 0x1c;
        1
    }
    fn awaited(&mut self) {
        self.seen.push(self.screen.text());
    }
}
