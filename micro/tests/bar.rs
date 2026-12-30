//! The status bar on a terminal: what a person sees, whatever a program
//! writes.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use gala_micro::bar::Bar;
use gala_micro::kernel::{Kernel, Platform};
use gala_micro::mem::PAGE;
use gala_micro::{BOARD_PAGES, COLUMNS, ROWS};

/// As much of a VT100 as the bar and these tests use, 80x25.
struct Terminal {
    now: u64,
    cells: Vec<Vec<char>>,
    at: (usize, usize),
    saved: (usize, usize),
    region: (usize, usize),
    pending: Vec<u8>,
    bars: usize,
}

impl Terminal {
    fn new() -> Self {
        let cells = vec![vec![' '; COLUMNS]; ROWS + 1];
        let region = (0, ROWS);
        let (at, saved) = ((0, 0), (0, 0));
        Terminal { now: 0, cells, at, saved, region, pending: Vec::new(), bars: 0 }
    }
    fn row(&self, r: usize) -> String {
        self.cells[r].iter().collect::<String>().trim_end().into()
    }
    fn byte(&mut self, b: u8) {
        self.pending.push(b);
        let p = std::mem::take(&mut self.pending);
        match p.as_slice() {
            [0x1b] | [0x1b, b'['] => self.pending = p,
            [0x1b, b'7'] => (self.saved, self.bars) = (self.at, self.bars + 1),
            [0x1b, b'8'] => self.at = self.saved,
            [0x1b, b'c'] => {
                let (now, bars) = (self.now, self.bars);
                *self = Terminal { now, bars, ..Terminal::new() };
            }
            [0x1b, b'[', args @ .., last] if (0x40..=0x7e).contains(last) => {
                let text = std::str::from_utf8(args).unwrap();
                let n: Vec<usize> = text.split(';').map(|a| a.parse().unwrap_or(0)).collect();
                let arg = |i: usize, or: usize| n.get(i).copied().filter(|&v| v > 0).unwrap_or(or);
                match last {
                    b'H' => self.at = (arg(0, 1) - 1, arg(1, 1) - 1),
                    b'J' => self.cells = vec![vec![' '; COLUMNS]; ROWS + 1],
                    b'r' => {
                        self.region = (arg(0, 1) - 1, arg(1, ROWS + 1) - 1);
                        self.at = (0, 0);
                    }
                    _ => {}
                }
            }
            [0x1b, ..] => self.pending = p,
            [b'\r'] => self.at.1 = 0,
            [b'\n'] if self.at.0 == self.region.1 => {
                self.cells.remove(self.region.0);
                self.cells.insert(self.region.1, vec![' '; COLUMNS]);
            }
            [b'\n'] => self.at.0 += 1,
            _ => match std::str::from_utf8(&p) {
                Ok(s) => {
                    self.cells[self.at.0][self.at.1] = s.chars().next().unwrap();
                    self.at.1 = (self.at.1 + 1).min(COLUMNS - 1);
                }
                Err(e) => {
                    assert!(e.error_len().is_none(), "a character was split: {p:02x?}");
                    self.pending = p;
                }
            },
        }
    }
}

impl Platform for Terminal {
    fn now(&mut self) -> u64 {
        self.now += 10;
        self.now
    }
    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|&b| self.byte(b));
    }
    fn idle(&mut self, until: Option<u64>) {
        self.now = until.unwrap().max(self.now);
    }
}

const SECOND: u64 = 10_000_000;

#[test]
fn shows_the_free_ram() {
    let mut t = Terminal::new();
    Bar::new(&mut t, 520).memory("vi", 25, 100);
    assert_eq!(t.row(24), " FREE RAM 300 KB of 520 KB [#########...........] vi uses 100 KB");
}

#[test]
fn a_real_program_scrolls_above_it() {
    let exe = concat!(env!("CARGO_MANIFEST_DIR"), "/../user/bin/thread_test.exe");
    let exe = std::fs::read(exe).unwrap();
    let mut pool = vec![[0u8; PAGE]; BOARD_PAGES];
    let mut t = Terminal::new();
    let mut bar = Bar::new(&mut t, 520);
    for _ in 0..30 {
        assert_eq!(Kernel::new(&mut pool, &mut bar).run("thread_test.exe", &exe).status, 0);
    }
    assert!(t.row(24).contains("thread_test.exe uses "), "{}", t.row(24));
    assert!(t.row(24).starts_with(" FREE RAM "), "{}", t.row(24));
    assert!((0..24).any(|r| t.row(r) == "thread_test: ok"));
    assert!((0..24).all(|r| !t.row(r).contains("FREE RAM")));
}

/// Between any two bytes of what editors write, the bar may be due: the
/// program's screen is the one it would have had without it.
#[test]
fn never_disturbs_the_program() {
    let output = "\x1b[2J\x1b[3;5Hcaf\u{e9} \u{2502} \u{1f980}\x1b7\x1b[9;9Hx\x1b8y\x1b[r\
                  \x1b[?1049h\x1b[24;1Hlast\r\nnext\x1b[1;1Htop\x1bc\x1b[24;3Hafter\r\nreset";
    let screen = |step: usize| {
        let mut t = Terminal::new();
        {
            let mut bar = Bar::new(&mut t, 520);
            for (i, piece) in output.as_bytes().chunks(step).enumerate() {
                bar.write(piece);
                let later = bar.now() + SECOND;
                // A sleep would draw it too: only the time passes here.
                bar.memory("vi", 1 + i % 50, 100);
                bar.idle(Some(later));
            }
            bar.write(b"");
            bar.memory("vi", 60, 100);
        }
        assert!(t.row(24).starts_with(" FREE RAM 160 KB"), "step {step}: {:?}", t.row(24));
        ((0..24).map(|r| t.row(r)).collect::<Vec<_>>(), t.at)
    };
    let whole = screen(output.len());
    assert!(whole.0.contains(&"  after".to_string()), "{whole:?}");
    for step in 1..12 {
        assert_eq!(screen(step), whole, "in pieces of {step}");
    }
}

/// A program that changes its memory all the time does not fill the line.
#[test]
fn is_drawn_four_times_a_second_at_most() {
    let mut t = Terminal::new();
    {
        let mut bar = Bar::new(&mut t, 520);
        while bar.now() < SECOND {
            let used = (bar.now() / 100 % 90) as usize;
            bar.memory("busy", used, 100);
        }
    }
    assert!((3..=5).contains(&t.bars), "{} bars", t.bars);
}
