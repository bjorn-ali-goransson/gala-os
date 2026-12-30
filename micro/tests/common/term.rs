//! The terminal at the other end: what a person sees on its 80x24 screen,
//! and what a terminal answers by itself.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros, dead_code)]

use gala_micro::kernel::Platform;
use gala_micro::{COLUMNS, ROWS};
use std::collections::VecDeque;

enum State {
    Ground,
    Escape,
    Csi(String),
    Osc(String),
}

pub struct Term {
    pub now: u64,
    pub cells: Vec<Vec<char>>,
    pub cursor: (usize, usize),
    pub title: String,
    pub answers: VecDeque<u8>,
    state: State,
    part: Vec<u8>,
    /// The most pages the program held, and bytes it wrote.
    pub pages: usize,
    pub bytes: usize,
    /// (used pages, bytes) each time it began to wait for a key.
    pub waits: Vec<(usize, usize)>,
    used: usize,
    pub log: String,
    logging: bool,
}

impl Term {
    pub fn new() -> Self {
        Term {
            now: 0,
            cells: vec![vec![' '; COLUMNS]; ROWS],
            cursor: (0, 0),
            title: String::new(),
            answers: VecDeque::new(),
            state: State::Ground,
            part: Vec::new(),
            pages: 0,
            bytes: 0,
            waits: Vec::new(),
            used: 0,
            log: String::new(),
            logging: false,
        }
    }

    pub fn screen(&self) -> String {
        let row = |r: &Vec<char>| r.iter().collect::<String>().trim_end().to_owned();
        self.cells.iter().map(row).collect::<Vec<_>>().join("\n")
    }

    pub fn row(&self, n: usize) -> String {
        self.cells[n].iter().collect()
    }

    fn feed(&mut self, c: char) {
        match std::mem::replace(&mut self.state, State::Ground) {
            State::Ground => match c {
                '\x1b' => self.state = State::Escape,
                '\r' => self.cursor.0 = 0,
                '\n' => self.line_feed(),
                '\x08' => self.cursor.0 = self.cursor.0.saturating_sub(1),
                c if c < ' ' => {}
                c => {
                    if self.cursor.0 >= COLUMNS {
                        self.cursor.0 = 0;
                        self.line_feed();
                    }
                    self.cells[self.cursor.1][self.cursor.0] = c;
                    self.cursor.0 += 1;
                }
            },
            State::Escape => match c {
                '[' => self.state = State::Csi(String::new()),
                ']' => self.state = State::Osc(String::new()),
                _ => {}
            },
            State::Csi(mut s) => {
                if ('@'..='~').contains(&c) {
                    self.csi(&s, c);
                } else {
                    s.push(c);
                    self.state = State::Csi(s);
                }
            }
            State::Osc(mut s) => match c {
                '\x07' => self.osc(&s),
                '\x1b' => {
                    self.osc(&s);
                    self.state = State::Escape; // its backslash
                }
                c => {
                    s.push(c);
                    self.state = State::Osc(s);
                }
            },
        }
    }

    fn line_feed(&mut self) {
        if self.cursor.1 + 1 < ROWS {
            self.cursor.1 += 1;
        } else {
            self.cells.remove(0);
            self.cells.push(vec![' '; COLUMNS]);
        }
    }

    fn csi(&mut self, s: &str, end: char) {
        let n: Vec<usize> = s.split(';').map(|p| p.parse().unwrap_or(0)).collect();
        let arg = |i: usize| n.get(i).copied().unwrap_or(0).max(1);
        match end {
            'H' => self.cursor = ((arg(1) - 1).min(COLUMNS - 1), (arg(0) - 1).min(ROWS - 1)),
            'A' => self.cursor.1 = self.cursor.1.saturating_sub(arg(0)),
            'B' => self.cursor.1 = (self.cursor.1 + arg(0)).min(ROWS - 1),
            'C' => self.cursor.0 = (self.cursor.0 + arg(0)).min(COLUMNS - 1),
            'D' => self.cursor.0 = self.cursor.0.saturating_sub(arg(0)),
            'K' => {
                let (x, y) = self.cursor;
                self.cells[y][x.min(COLUMNS)..].fill(' ');
            }
            'J' if n[0] == 2 => self.cells.iter_mut().for_each(|r| r.fill(' ')),
            'h' | 'l' if s.contains("1049") => self.cells.iter_mut().for_each(|r| r.fill(' ')),
            'n' if n[0] == 6 => {
                let at = format!("\x1b[{};{}R", self.cursor.1 + 1, self.cursor.0 + 1);
                self.answers.extend(at.bytes());
            }
            'c' if s.is_empty() => self.answers.extend(b"\x1b[?62;22c"),
            _ => {}
        }
    }

    fn osc(&mut self, s: &str) {
        if let Some(title) = s.strip_prefix("0;") {
            self.title = title.to_owned();
        }
    }
}

impl Platform for Term {
    fn now(&mut self) -> u64 {
        self.now += 10;
        self.now
    }
    fn write(&mut self, bytes: &[u8]) {
        // The kernel's log is not the program's screen (a line comes in
        // several writes).
        if self.logging || bytes.starts_with(b"micro: ") {
            self.log.push_str(&String::from_utf8_lossy(bytes));
            self.logging = !bytes.ends_with(b"\n");
            return;
        }
        self.bytes += bytes.len();
        self.part.extend_from_slice(bytes);
        // A character may come in two writes; a byte that is none shows as
        // U+FFFD.
        let part = std::mem::take(&mut self.part);
        let whole = match std::str::from_utf8(&part) {
            Err(e) if e.error_len().is_none() => e.valid_up_to(),
            _ => part.len(),
        };
        let (text, rest) = part.split_at(whole);
        String::from_utf8_lossy(text).chars().for_each(|c| self.feed(c));
        self.part = rest.to_vec();
    }
    fn idle(&mut self, until: Option<u64>) {
        self.now = until.expect("idle with nothing to wait for").max(self.now);
    }
    fn read(&mut self, buf: &mut [u8]) -> usize {
        let n = self.answers.len().min(buf.len());
        for (b, a) in buf.iter_mut().zip(self.answers.drain(..n)) {
            *b = a;
        }
        n
    }
    fn awaited(&mut self) -> bool {
        self.waits.push((self.used, self.bytes));
        false
    }
    fn memory(&mut self, _: &str, used: usize, _: usize) {
        self.used = used;
        self.pages = self.pages.max(used);
    }
}
