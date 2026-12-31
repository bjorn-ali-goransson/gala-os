//! The status bar on a terminal: what a person sees, whatever a program
//! writes.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

mod common;
use common::{Rng, shorten};
use gala_micro::bar::Bar;
use gala_micro::kernel::{Kernel, Platform};
use gala_micro::mem::PAGE;
use gala_micro::{BOARD_PAGES, COLUMNS, ROWS};

const SECOND: u64 = 10_000_000;

#[test]
fn shows_the_free_ram() {
    let mut t = Screen::new(ROWS + 1);
    Bar::new(&mut t, 520).memory("vi", 25, 100);
    assert_eq!(t.text(24), " FREE RAM 300 KB of 520 KB [#########...........] vi uses 100 KB");
}

#[test]
fn names_no_program_when_none_runs() {
    let mut t = Screen::new(ROWS + 1);
    Bar::new(&mut t, 520).memory("", 0, 100);
    assert_eq!(t.text(24), " FREE RAM 400 KB of 520 KB [#####...............]");
}

/// What the board has to say takes the gauge's place, never the free RAM's,
/// and is there again after whatever removed the bar.
#[test]
fn says_what_the_board_has_to_say() {
    let mut t = Screen::new(ROWS + 1);
    t.notice = (1, "Type 012345 on it, then Enter".into());
    let mut bar = Bar::new(&mut t, 520);
    bar.memory("vi", 25, 100);
    let now = bar.now();
    bar.idle(Some(now + SECOND));
    bar.write(b"\x1b[2J");
    bar.idle(Some(now + 2 * SECOND));
    assert_eq!(t.text(24), " FREE RAM 300 KB of 520 KB | Type 012345 on it, then Enter");
    // A new one while nobody writes; the longest there is, cut at the end.
    t.notice = (2, "x".repeat(200));
    let mut bar = Bar::new(&mut t, 520);
    bar.memory("vi", 25, 100);
    let now = bar.now();
    // It is drawn when the last one is old enough.
    bar.idle(Some(now + SECOND));
    bar.idle(Some(now + 2 * SECOND));
    assert_eq!(t.text(24), format!(" FREE RAM 300 KB of 520 KB | {}", "x".repeat(50)));
    // Nothing more to say.
    t.notice = (3, String::new());
    let mut bar = Bar::new(&mut t, 520);
    bar.memory("vi", 25, 100);
    let now = bar.now();
    // It is drawn when the last one is old enough.
    bar.idle(Some(now + SECOND));
    bar.idle(Some(now + 2 * SECOND));
    assert_eq!(t.text(24), " FREE RAM 300 KB of 520 KB [#########...........] vi uses 100 KB");
}

#[test]
fn a_real_program_scrolls_above_it() {
    let exe = concat!(env!("CARGO_MANIFEST_DIR"), "/../user/bin/thread_test.exe");
    let exe = std::fs::read(exe).unwrap();
    let mut pool = vec![[0u8; PAGE]; BOARD_PAGES];
    let mut t = Screen::new(ROWS + 1);
    let mut bar = Bar::new(&mut t, 520);
    for _ in 0..30 {
        assert_eq!(Kernel::new(&mut pool, &mut bar).run("thread_test.exe", &exe).status, 0);
    }
    assert!(t.text(24).contains("thread_test.exe uses "), "{}", t.text(24));
    assert!(t.text(24).starts_with(" FREE RAM "), "{}", t.text(24));
    assert!((0..24).any(|r| t.text(r) == "thread_test: ok"));
    assert!((0..24).all(|r| !t.text(r).contains("FREE RAM")));
}

/// Between any two bytes of what editors write, the bar may be due: the
/// program's screen is the one it would have had without it.
#[test]
fn never_disturbs_the_program() {
    let output = "\x1b[2J\x1b[3;5Hcaf\u{e9} \u{2502} \u{1f980}\x1b7\x1b[9;9Hx\x1b8y\x1b[r\
                  \x1b[?1049h\x1b[24;1Hlast\r\nnext\x1b[1;1Htop\x1bc\x1b[24;3Hafter\r\nreset";
    let screen = |step: usize| {
        let mut t = Screen::new(ROWS + 1);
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
        assert!(t.text(24).starts_with(" FREE RAM 160 KB"), "step {step}: {:?}", t.text(24));
        ((0..24).map(|r| t.text(r)).collect::<Vec<_>>(), t.c.at)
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
    let mut t = Screen::new(ROWS + 1);
    {
        let mut bar = Bar::new(&mut t, 520);
        while bar.now() < SECOND {
            let used = (bar.now() / 100 % 90) as usize;
            bar.memory("busy", used, 100);
        }
    }
    assert!((3..=5).contains(&t.bars.len()), "{} bars", t.bars.len());
}

/// As much of a terminal as the bar and these tests use, of any number of
/// rows.
#[derive(Clone)]
struct Screen {
    rows: usize,
    cells: Vec<Vec<char>>,
    c: Cursor,
    saved: Cursor,
    region: (usize, usize),
    /// A sequence or string so far, and a character.
    seq: Vec<u8>,
    utf8: Vec<u8>,
    now: u64,
    bars: Vec<u64>,
    notice: (u32, String),
}

#[derive(Clone, Copy, PartialEq, Debug, Default)]
struct Cursor {
    at: (usize, usize),
    origin: bool,
    /// DEC's line drawing in G0; G1 (ASCII) shifted in.
    graphics: bool,
    shifted: bool,
}

impl Screen {
    fn new(rows: usize) -> Self {
        Screen {
            rows,
            cells: vec![vec![' '; COLUMNS]; rows],
            c: Cursor::default(),
            saved: Cursor::default(),
            region: (0, rows - 1),
            seq: Vec::new(),
            utf8: Vec::new(),
            now: 0,
            bars: Vec::new(),
            notice: (0, String::new()),
        }
    }
    fn go(&mut self, row: usize, column: usize) {
        let (top, bottom) = if self.c.origin { self.region } else { (0, self.rows - 1) };
        self.c.at = ((top + row).min(bottom), column.min(COLUMNS - 1));
    }
    fn print(&mut self, ch: char) {
        let ch = if self.c.graphics && !self.c.shifted && ch.is_ascii_lowercase() {
            char::from_u32(0x2500 + ch as u32).unwrap()
        } else {
            ch
        };
        let (r, c) = self.c.at;
        self.cells[r][c] = ch;
        self.c.at.1 = (c + 1).min(COLUMNS - 1);
    }
    fn sequence(&mut self, s: &[u8]) {
        match s {
            b"7" => {
                self.saved = self.c;
                self.bars.push(self.now);
            }
            b"8" => self.c = self.saved,
            b"c" => {
                *self = Screen { now: self.now, bars: self.bars.clone(), ..Screen::new(self.rows) }
            }
            b"#8" => {
                self.region = (0, self.rows - 1);
                self.cells = vec![vec!['E'; COLUMNS]; self.rows];
                self.c.at = (0, 0);
            }
            b"(0" => self.c.graphics = true,
            b"(B" => self.c.graphics = false,
            [b'[', args @ .., last] => {
                let mark = args.iter().copied().find(|b| !b.is_ascii_digit() && *b != b';');
                let text: String = args.iter().filter(|b| **b < b'<').map(|b| *b as char).collect();
                let n: Vec<usize> = text.split(';').map(|a| a.parse().unwrap_or(0)).collect();
                let arg = |i: usize| n.get(i).copied().unwrap_or(0);
                match (mark, last) {
                    (None, b'H' | b'f') => self.go(arg(0).max(1) - 1, arg(1).max(1) - 1),
                    (None, b'd') => self.go(arg(0).max(1) - 1, self.c.at.1),
                    (None, b'B') => self.c.at.0 = (self.c.at.0 + arg(0).max(1)).min(self.region.1),
                    (None, b's') if args.is_empty() => self.saved = self.c,
                    (None, b'u') if args.is_empty() => self.c = self.saved,
                    (None, b'@') => {
                        let (r, c) = self.c.at;
                        self.cells[r].insert(c, ' ');
                        self.cells[r].truncate(COLUMNS);
                    }
                    (None, b'J') => {
                        let (r, c) = self.c.at;
                        for (i, cell) in self.cells.iter_mut().flatten().enumerate() {
                            let before = i <= r * COLUMNS + c;
                            let after = i >= r * COLUMNS + c;
                            if [after, before, true, true].get(arg(0)) == Some(&true) {
                                *cell = ' ';
                            }
                        }
                    }
                    (None, b'r') => {
                        let bottom = if arg(1) == 0 { self.rows } else { arg(1).min(self.rows) };
                        if arg(0).max(1) < bottom {
                            self.region = (arg(0).max(1) - 1, bottom - 1);
                            self.go(0, 0);
                        }
                    }
                    (Some(b'?'), b'h' | b'l') if arg(0) == 6 => {
                        self.c.origin = *last == b'h';
                        self.go(0, 0);
                    }
                    (Some(b'!'), b'p') => {
                        self.region = (0, self.rows - 1);
                        self.c = Cursor { at: self.c.at, ..Cursor::default() };
                        self.saved = Cursor::default();
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    fn byte(&mut self, b: u8) {
        match b {
            0x1b => (self.seq, self.utf8) = (vec![0x1b], Vec::new()),
            0x18 | 0x1a => (self.seq, self.utf8) = (Vec::new(), Vec::new()),
            _ if !self.seq.is_empty() => {
                let string = self.seq.get(1).is_some_and(|b| b"]P_^X".contains(b));
                if string {
                    if b == 7 && self.seq[1] == b']' {
                        self.seq.clear();
                    }
                } else if b < 0x20 {
                    self.control(b);
                } else {
                    self.seq.push(b);
                    let s = self.seq[1..].to_vec();
                    let over = match s[0] {
                        b'[' => s.len() > 1 && (0x40..0x7f).contains(&b),
                        0x20..0x30 => s.len() > 1 && b >= 0x30,
                        b => !b"]P_^X".contains(&b),
                    };
                    if over {
                        self.seq.clear();
                        self.sequence(&s);
                    }
                }
            }
            0..0x20 => {
                self.utf8.clear();
                self.control(b);
            }
            _ => {
                if b & 0xc0 != 0x80 && !self.utf8.is_empty() {
                    self.utf8.clear();
                    self.print('\u{fffd}');
                }
                self.utf8.push(b);
                match std::str::from_utf8(&self.utf8) {
                    Ok(s) => {
                        let ch = s.chars().next().unwrap();
                        self.utf8.clear();
                        self.print(ch);
                    }
                    Err(e) if e.error_len().is_some() => {
                        self.utf8.clear();
                        self.print('\u{fffd}');
                    }
                    Err(_) => {}
                }
            }
        }
    }
    fn control(&mut self, b: u8) {
        match b {
            b'\r' => self.c.at.1 = 0,
            b'\n' if self.c.at.0 == self.region.1 => {
                self.cells.remove(self.region.0);
                self.cells.insert(self.region.1, vec![' '; COLUMNS]);
            }
            b'\n' => self.c.at.0 = (self.c.at.0 + 1).min(self.rows - 1),
            0x0e => self.c.shifted = true,
            0x0f => self.c.shifted = false,
            _ => {}
        }
    }
    fn text(&self, r: usize) -> String {
        self.cells[r].iter().collect::<String>().trim_end().into()
    }
}

impl Platform for Screen {
    fn now(&mut self) -> u64 {
        self.now += 10;
        self.now
    }
    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|&b| self.byte(b));
    }
    fn idle(&mut self, until: Option<u64>) {
        self.now = until.unwrap_or(0).max(self.now);
    }
    fn notice(&mut self, seen: &mut u32, text: &mut [u8]) -> Option<usize> {
        if core::mem::replace(seen, self.notice.0) == self.notice.0 {
            return None;
        }
        let said = self.notice.1.bytes();
        Some(text.iter_mut().zip(said).map(|(to, from)| *to = from).count())
    }
}

/// Output made of what the bar must follow, whole and cut short. Every
/// program has the named limits' (`bar`): it restores a cursor once, and
/// has no region that ends above its last row.
fn hostile(r: &mut Rng) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut saved = false;
    for _ in 0..1 + r.below(30) {
        let (a, b) = (r.pick(&[0, 1, 2, 9, 23, 24, 25, 26, 99, 65_561]), r.below(90));
        let whole: &[&str] = &[
            "text",
            "\r\n",
            "\n\n",
            "\u{e9}\u{2502}\u{1f980}",
            "\x1b[2J",
            "\x1b[J",
            "\x1b[1J",
            "\x1b[r",
            "\x1b[1;1H",
            "\x1b[?6h",
            "\x1b[?6l",
            "\x1b[?25l",
            "\x1b[?1049h",
            "\x1b[!p",
            "\x1bc",
            "\x1b#8",
            "\x1b(0",
            "\x1b(B",
            "\x0e",
            "\x0f",
            "\x1b$(C",
            "\x1b]0;a title\x07",
            "\x1b]0;a title\x1b\\",
            "\x1bPq a\x07b\x1b\\",
            "\x1b[38;5;196m",
            "\x1b[3\n1m",
        ];
        let made = match r.below(8) {
            0 => format!("\x1b[{a};{b}H"),
            1 => format!("\x1b[{a}d"),
            2 => format!("\x1b[{};{}r", r.pick(&[0, 1, 3, 10, 23]), a.max(24)),
            3 => format!("\x1b[{a}B"),
            4 if saved => r.pick(&["\x1b8", "\x1b[u"]).into(),
            4 => r.pick(&["\x1b7", "\x1b[s"]).into(),
            _ => r.pick(whole).into(),
        };
        if made == "\x1bc" || made == "\x1b[!p" {
            saved = false;
        } else if ["\x1b7", "\x1b[s", "\x1b8", "\x1b[u"].contains(&made.as_str()) {
            saved = !saved;
        }
        let mut made = made.into_bytes();
        // Cut short: not a saved cursor, whose pairs would be lost.
        if r.one_in(8) && made.len() > 2 && !made.ends_with(b"s") && !made.ends_with(b"u") {
            made.truncate(1 + r.below(made.len() as u64 - 1) as usize);
            made.extend(r.pick(&[&b"\x18"[..], b"\x1b[m", b"\x1a"]));
        }
        if r.one_in(20) {
            made = vec![r.pick(&[0xe2, 0xf0, 0xc3, 0x80, 0xff])];
        }
        out.push(made);
    }
    out
}

/// Whatever a program writes, in whatever pieces, its rows and its cursor
/// are those of a terminal of its size without a bar.
#[test]
fn hostile_output_does_not_meet_the_bar() {
    for seed in 0..800 {
        let mut r = Rng::new(seed);
        let ops = hostile(&mut r);
        let differs = |ops: &[Vec<u8>]| -> Option<String> {
            let mut r = Rng::new(seed);
            // Shortened, a restored cursor may have lost its saving.
            let mut saved = false;
            let kept = ops.iter().filter(|o| {
                let (saves, restores) = (o.ends_with(b"\x1b7") || o.ends_with(b"\x1b[s"), {
                    o.ends_with(b"\x1b8") || o.ends_with(b"\x1b[u")
                });
                let resets = o.ends_with(b"\x1bc") || o.ends_with(b"\x1b[!p");
                let keep = saved || !restores;
                saved = saves || saved && !restores && !resets;
                keep
            });
            let bytes = kept.flatten().copied().collect::<Vec<u8>>();
            let mut plain = Screen::new(ROWS);
            plain.write(&bytes);
            let mut t = Screen::new(ROWS + 1);
            let mut bar = Bar::new(&mut t, 520);
            let mut rest = &bytes[..];
            while !rest.is_empty() {
                let (piece, next) = rest.split_at(1 + r.below(8.min(rest.len() as u64)) as usize);
                rest = next;
                bar.write(piece);
                let later = bar.now() + SECOND;
                bar.idle(Some(later));
                bar.idle(Some(later));
                bar.memory("vi", r.below(100) as usize, 100);
            }
            let rows = |s: &Screen| (0..ROWS).map(|r| s.text(r)).collect::<Vec<_>>();
            if rows(&t) != rows(&plain) || t.c != plain.c {
                return Some(format!(
                    "{:#?}\n{:?}\nnot\n{:#?}\n{:?}",
                    rows(&t),
                    t.c,
                    rows(&plain),
                    plain.c
                ));
            }
            // A program's end puts the bar back whatever it left.
            let mut bar = Bar::new(&mut t, 520);
            bar.write(&bytes);
            bar.settle();
            bar.idle(Some(1000 * SECOND));
            bar.memory("next", 25, 100);
            let shows = t.text(ROWS).starts_with(" FREE RAM 300 KB");
            (!shows || t.region != (0, ROWS - 1)).then(|| t.text(ROWS))
        };
        if differs(&ops).is_some() {
            let ops = shorten(ops, |o| differs(o).is_some());
            let text: Vec<_> = ops.iter().map(|o| String::from_utf8_lossy(o)).collect();
            panic!("seed {seed}: {text:?}: {}", differs(&ops).unwrap());
        }
    }
}

/// A sequence's end is seen whichever way it is written.
#[test]
fn the_bar_comes_back() {
    for output in [
        "\x1b]0;title\x1b\\",
        "\x1b]0;title\x07",
        "\x1bPq\x1b\\",
        "\x1b]0;cut\x18",
        "\x1b[12\x1a",
        "\x1b7\x1b[!p",
        "\x1b[25;80Hover the bar\x1b[2J",
    ] {
        let mut t = Screen::new(ROWS + 1);
        let mut bar = Bar::new(&mut t, 520);
        bar.memory("vi", 1, 100);
        bar.write(output.as_bytes());
        let later = bar.now() + SECOND;
        bar.idle(Some(later));
        bar.memory("vi", 25, 100);
        assert!(t.text(ROWS).starts_with(" FREE RAM 300 KB"), "{output:?}: {}", t.text(ROWS));
    }
}

/// Nor does one that sleeps all the time, or clears its screen, fill the
/// line with bars; and hiding the cursor removes nothing.
#[test]
fn is_not_drawn_more_often_for_a_sleeper() {
    for (output, most) in [("", 5), ("\x1b[2J", 5), ("\x1b[?25l\x1b[?25h", 5)] {
        let mut t = Screen::new(ROWS + 1);
        let mut bar = Bar::new(&mut t, 520);
        let mut n = 0;
        while bar.now() < SECOND {
            n += 1;
            bar.write(output.as_bytes());
            bar.memory("busy", n % 90, 100);
            let soon = bar.now() + 10_000;
            bar.idle(Some(soon));
        }
        assert!(t.bars.len() <= most, "{output:?}: {} bars", t.bars.len());
    }
}
