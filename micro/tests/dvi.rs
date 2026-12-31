//! The monitor's picture, from what the board gives HSTX to what a monitor
//! makes of it: HSTX is modelled here bit by bit (its command expander,
//! TMDS encoders, shift register and pin selection, by the RP2350's
//! register descriptions and DVI 1.0), and a receiver that knows only the
//! eight wires takes them apart again: the clock, the control symbols, the
//! syncs' times and the pixels.
//!
//! What this cannot show is electrical: levels, edges, the monitor's
//! tolerance, and that HSTX is as its descriptions say.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use gala_micro::bar::Bar;
use gala_micro::dvi::{self, BITS, CSR, EXPAND_SHIFT, EXPAND_TMDS, LINES, Send};
use gala_micro::font;
use gala_micro::kernel::Platform;
use gala_micro::vt::{self, Screen, Vt};
use gala_micro::{COLUMNS, ROWS};
use std::sync::atomic::Ordering::Relaxed;

/// VESA DMT, 640x480 at 60 Hz: total, front porch, pulse, back porch.
const H: [usize; 4] = [800, 16, 96, 48];
const V: [usize; 4] = [525, 10, 2, 33];

struct Null;
impl Platform for Null {
    fn now(&mut self) -> u64 {
        0
    }
    fn write(&mut self, _: &[u8]) {}
    fn idle(&mut self, _: Option<u64>) {}
}

/// DVI 1.0, figure 3-5: one lane's encoder.
#[derive(Default)]
struct Encoder {
    disparity: i32,
}

impl Encoder {
    fn encode(&mut self, d: u8) -> u32 {
        let ones = d.count_ones();
        let xnor = ones > 4 || ones == 4 && d & 1 == 0;
        let mut q = u32::from(d & 1);
        for n in 1..8 {
            let bit = (q >> (n - 1) ^ u32::from(d) >> n ^ u32::from(xnor)) & 1;
            q |= bit << n;
        }
        let q8 = u32::from(!xnor);
        let balance = 2 * q.count_ones() as i32 - 8;
        let invert = if self.disparity == 0 || balance == 0 {
            q8 == 0
        } else {
            (self.disparity > 0) == (balance > 0)
        };
        let symbol = u32::from(invert) << 9 | q8 << 8 | if invert { !q & 0xff } else { q };
        self.disparity += 2 * symbol.count_ones() as i32 - 10;
        symbol
    }
}

/// HSTX with the board's register values: words in, the eight pins out, a
/// byte for each half cycle of its clock.
#[derive(Default)]
struct Hstx {
    lanes: [Encoder; 3],
    clock: u32,
    pins: Vec<u8>,
}

fn field(value: u32, low: u32, bits: u32) -> u32 {
    value >> low & ((1 << bits) - 1)
}

impl Hstx {
    /// A line's words: commands and what follows them, to the last.
    fn send(&mut self, words: &[u32]) {
        assert_eq!(CSR & 0b11, 0b11, "HSTX and its expander are on");
        let mut words = words.iter().copied();
        while let Some(command) = words.next() {
            let (kind, count) = (command >> 12, command & 0xfff);
            if kind == 0xf {
                continue;
            }
            assert!(command >> 16 == 0 && kind < 4 && count > 0, "command {command:#x}");
            let (tmds, repeat) = (kind & 2 != 0, kind & 1 != 0);
            let from = if tmds { 16 } else { 0 };
            let (shift, uses) = (field(EXPAND_SHIFT, from, 5), field(EXPAND_SHIFT, from + 8, 5));
            let (mut word, mut left) = (0, 0);
            for n in 0..count {
                if left == 0 && (n == 0 || !repeat) {
                    word = words.next().expect("a word of data");
                    left = uses;
                }
                let symbol = if tmds { self.encode(word) } else { word };
                self.symbol(symbol);
                if !tmds {
                    self.lanes = Default::default();
                }
                word = word.rotate_right(shift);
                left = left.saturating_sub(1);
            }
            assert!(repeat || left == 0, "words are used up with their command");
        }
    }

    fn encode(&mut self, word: u32) -> u32 {
        (0..3).fold(0, |all, n| {
            let turned = word.rotate_right(field(EXPAND_TMDS, 8 * n, 5));
            let bits = field(EXPAND_TMDS, 8 * n + 5, 3) + 1;
            let value = turned as u8 & (0xff << (8 - bits)) as u8;
            all | self.lanes[n as usize].encode(value) << (10 * n)
        })
    }

    /// The output shift register, for one word of the expander's.
    fn symbol(&mut self, mut word: u32) {
        let (period, phase) = (2 * field(CSR, 28, 4), field(CSR, 24, 4));
        for _ in 0..field(CSR, 16, 5) {
            for half in 0..2 {
                let clock = (self.clock + phase) % period >= period / 2;
                self.clock += 1;
                let mut pins = 0;
                for (n, &bit) in BITS.iter().enumerate() {
                    let level = if bit >> 17 & 1 != 0 {
                        clock
                    } else {
                        word >> field(bit, 8 * half, 5) & 1 != 0
                    };
                    pins |= u8::from(level != (bit >> 16 & 1 != 0)) << n;
                }
                self.pins.push(pins);
            }
            word = word.rotate_right(field(CSR, 8, 5));
        }
    }
}

/// What a monitor has after its receiver: for each pixel's time, a colour or
/// the two syncs (vsync, hsync) as their wires' levels.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Got {
    Pixel([u8; 3]),
    Blank(bool, bool),
}

/// The pairs of the DVI Sock, GP12 first: the positive wire's number.
const LANE: [usize; 3] = [0, 6, 4];
const CLOCK: usize = 2;

fn receive(pins: &[u8]) -> Vec<Got> {
    for &p in pins {
        assert_eq!((p ^ p >> 1) & 0x55, 0x55, "each pair is one wire and its opposite");
    }
    // The clock: a period for ten bits, half of it high.
    let clock: Vec<bool> = pins.iter().map(|p| p >> CLOCK & 1 != 0).collect();
    for (n, w) in clock.windows(11).enumerate() {
        assert!(w[0] == w[10] && w[0] != w[5], "the clock at bit {n}");
    }
    let symbol = |at: usize, lane: usize| {
        (0..10).fold(0u16, |s, n| s | u16::from(pins[at + n] >> LANE[lane] & 1) << n)
    };
    // DVI 1.0, table 3-1: the symbols for C1 and C0.
    let control = |s: u16| {
        [0b11_0101_0100, 0b00_1010_1011, 0b01_0101_0100, 0b10_1010_1011]
            .iter()
            .position(|&c| c == s)
    };
    // Where symbols begin: a receiver finds it by the control symbols.
    let start = (0..10)
        .find(|&o| (0..16).all(|n| (0..3).all(|l| control(symbol(o + 10 * n, l)).is_some())))
        .expect("no control symbols");
    assert_eq!(start, 0);
    let decode = |s: u16| {
        let q = if s >> 9 & 1 != 0 { !s & 0xff } else { s & 0xff };
        let d = (q ^ q << 1) as u8;
        // Bit 0 has nothing below it.
        if s >> 8 & 1 != 0 { d } else { !d & 0xfe | d & 1 }
    };
    (0..pins.len() / 10)
        .map(|n| {
            let s = [0, 1, 2].map(|lane| symbol(10 * n, lane));
            match s.map(control) {
                [Some(c), Some(0), Some(0)] => Got::Blank(c & 2 != 0, c & 1 != 0),
                [None, None, None] => Got::Pixel([decode(s[2]), decode(s[1]), decode(s[0])]),
                other => panic!("pixel {n}: {other:?}"),
            }
        })
        .collect()
}

/// A frame as the board sends it: what the monitor gets.
fn frame(screen: &Screen, cursor_on: bool) -> Vec<Got> {
    let mut hstx = Hstx::default();
    let line = dvi::line();
    for n in 0..LINES {
        let words: Vec<u32> = match dvi::send(n, false) {
            Send::Same(words) => words.iter().map(|w| w.load(Relaxed)).collect(),
            Send::Picture(_) => panic!("a picture"),
            Send::Text(y) => {
                dvi::draw(screen, y, cursor_on, &line);
                line.iter().map(|w| w.load(Relaxed)).collect()
            }
        };
        hstx.send(&words);
    }
    receive(&hstx.pins)
}

/// The syncs where VESA has them, and between them the picture's rows.
fn picture(got: &[Got]) -> Vec<Vec<[u8; 3]>> {
    let [h_total, h_front, h_sync, h_back] = H;
    let [v_total, v_front, v_sync, v_back] = V;
    assert_eq!(got.len(), h_total * v_total);
    let mut rows = Vec::new();
    for (y, line) in got.chunks(h_total).enumerate() {
        let vsync = (v_front..v_front + v_sync).contains(&y);
        let active = y >= v_front + v_sync + v_back;
        let mut row = Vec::new();
        for (x, &got) in line.iter().enumerate() {
            let hsync = (h_front..h_front + h_sync).contains(&x);
            if active && x >= h_front + h_sync + h_back {
                let Got::Pixel(p) = got else { panic!("no pixel at {x}, {y}") };
                row.push(p);
            } else {
                // Both syncs are negative: a pulse is low.
                assert_eq!(got, Got::Blank(!vsync, !hsync), "at {x}, {y}");
            }
        }
        if active {
            rows.push(row);
        }
    }
    rows
}

/// A pixel by the text screen alone.
fn expected(screen: &Screen, x: usize, y: usize, cursor_on: bool) -> [u8; 3] {
    let Some(y) = y.checked_sub(dvi::BORDER).filter(|y| *y < 480 - 2 * dvi::BORDER) else {
        return [0; 3];
    };
    let (row, column) = ((y / 16).wrapping_sub(vt::TITLE), x / 8);
    #[cfg(feature = "graphics")]
    let title = screen.title_at(column).map(|(c, fg, bg)| (c, fg, bg, false));
    #[cfg(not(feature = "graphics"))]
    let title = None;
    let (c, fg, bg, under) = screen.at(row, column).or(title).unwrap();
    let glyph = font::CODES.iter().position(|&f| u32::from(f) == u32::from(c)).map_or(0, |n| n + 1);
    let mut on = font::ROWS[y % 16][glyph].load(Relaxed) >> (7 - x % 8) & 1 != 0;
    on |= under && y % 16 == 14;
    on ^= cursor_on && screen.cursor() == Some((row, column));
    let colour = if on { fg } else { bg };
    [8, 4, 0].map(|part| ((colour >> part & 0xf) as u8) << 4)
}

fn check(screen: &Screen, cursor_on: bool) -> Vec<Vec<[u8; 3]>> {
    let rows = picture(&frame(screen, cursor_on));
    assert_eq!((rows.len(), rows[0].len()), (480, 640));
    for (y, row) in rows.iter().enumerate() {
        for (x, &pixel) in row.iter().enumerate() {
            assert_eq!(pixel, expected(screen, x, y, cursor_on), "pixel {x}, {y}");
        }
    }
    rows
}

/// The status bar is one bar, from edge to edge.
#[test]
fn the_bar_reaches_the_edge() {
    let screen = Screen::new();
    let mut null = Null;
    let mut vt = Vt::new(&mut null, &screen);
    Bar::new(&mut vt, 520).memory("vi", 25, 100);
    let rows = check(&screen, false);
    let first = 480 - dvi::BORDER - 16;
    assert_ne!(rows[first][0], [0, 0, 0]);
    assert!(rows[first..first + 16].iter().all(|r| r[639] == rows[first][0]));
}

#[test]
fn a_monitor_gets_the_text() {
    let screen = Screen::new();
    #[cfg(feature = "graphics")]
    screen.set_title("a program with a title");
    let mut null = Null;
    let mut vt = Vt::new(&mut null, &screen);
    vt.write("\x1b[1;31mA\x1b[0;4;38;2;1;200;99;48;5;17m g│█▄─\x1b[0m".as_bytes());
    // Every glyph, in many colours.
    vt.write(b"\x1b[3;1H");
    for (n, c) in font::CODES.iter().enumerate() {
        let (r, g, b) = (n * 7 % 256, n * 13 % 256, n * 29 % 256);
        let c = char::from_u32(u32::from(*c)).unwrap();
        vt.write(format!("\x1b[38;2;{r};{g};{b};48;2;{b};{r};{g}m{c}").as_bytes());
    }
    vt.write("\u{1f980}\x1b[0;7m".as_bytes());
    vt.write(format!("\x1b[{};1H{}", vt::HEIGHT, "#".repeat(COLUMNS)).as_bytes());
    vt.write(b"\x1b[10;40H");
    let rows = check(&screen, true);
    check(&screen, false);
    // The cursor on an underlined cell.
    Vt::new(&mut null, &screen).write(b"\x1b[4munder\x1b[1;2H");
    check(&screen, true);
    const TOP: usize = dvi::BORDER + 16 * vt::TITLE;
    // Independent of this file's idea of the font: the A's bar and legs.
    let red = [0xf0, 0x50, 0x50];
    let a = |y: usize| -> String {
        rows[TOP + y][..8].iter().map(|&p| if p == red { '#' } else { '.' }).collect()
    };
    let glyph: Vec<String> = (0..16).map(a).collect();
    println!("{}", glyph.join("\n"));
    assert!(glyph.iter().any(|r| r.contains("#####")) && glyph.iter().any(|r| r.contains("##.")));
    assert!(
        rows[..dvi::BORDER]
            .iter()
            .chain(&rows[480 - dvi::BORDER..])
            .flatten()
            .all(|&p| p == [0; 3])
    );
}

/// A DMA channel is free when its line's last word is in the FIFO of 8, which
/// is when the ninth from the end leaves it: at the same pixel of every line,
/// or the second processor has less than a line's time for the next one.
#[test]
fn channels_finish_a_line_apart() {
    let text = dvi::line();
    let done = |n| {
        let words: Vec<u32> = match dvi::send(n, false) {
            Send::Same(words) => words.iter().map(|w| w.load(Relaxed)).collect(),
            Send::Picture(_) => panic!("a picture"),
            Send::Text(_) => text.iter().map(|w| w.load(Relaxed)).collect(),
        };
        let (mut left_at, mut pixel, mut at) = (Vec::new(), 0, 0);
        while at < words.len() {
            let (kind, count) = (words[at] >> 12, words[at] & 0xfff);
            left_at.push(pixel);
            let data = match kind {
                0xf => 0,
                2 => count / 2,
                _ => 1,
            };
            left_at.extend((0..data).map(|n| pixel + 2 * n));
            pixel += if kind == 0xf { 0 } else { count };
            at += 1 + data as usize;
        }
        assert_eq!(pixel, 800);
        left_at[words.len() - 9]
    };
    for n in 0..LINES {
        assert!((782..=784).contains(&done(n)), "line {n}: {}", done(n));
    }
}

/// The mode's own numbers, and the clock the board makes for it.
#[test]
fn the_mode_is_640x480_at_60() {
    let [h, ..] = H;
    assert_eq!((LINES, ROWS + 1), (V[0], 25));
    let pixels = f64::from(dvi::CLOCK) / 5.0;
    assert!((pixels / 25_175_000.0 - 1.0).abs() < 0.005, "{pixels} pixels a second");
    let (lines, frames) = (pixels / h as f64, pixels / (h * LINES) as f64);
    assert!((lines - 31_469.0).abs() < 100.0 && (frames - 59.94).abs() < 0.1, "{lines} {frames}");
}
