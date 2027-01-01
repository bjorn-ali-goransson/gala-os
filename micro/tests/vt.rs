//! The board's own terminal: what stands on it after what programs write,
//! checked by hand, against the tests' other terminal while Microsoft Edit
//! and BusyBox's vi run, and with whatever a hostile program may write.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

#[path = "common/term.rs"]
mod term;

use gala_micro::kernel::{KERNEL32, Kernel, Platform};
use gala_micro::mem::{CodeCache, PAGE};
use gala_micro::script::Script;
use gala_micro::show::{Machine, opening};
use gala_micro::store::Store;
use gala_micro::vt::{HEIGHT, REPORT, Screen, Vt};
use gala_micro::{COLUMNS, ROWS, bar::Bar, demo, linux};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::AtomicU32;
use term::{Term, Waiting};

/// A board without a terminal, or with one that `answers`.
#[derive(Default)]
struct Board {
    answers: bool,
    now: u64,
    slept: u32,
}

impl Platform for Board {
    fn now(&mut self) -> u64 {
        self.now += 1000;
        self.now
    }
    fn write(&mut self, _: &[u8]) {}
    fn idle(&mut self, _: Option<u64>) {
        self.slept += 1;
    }
    fn answers(&mut self) -> bool {
        self.answers
    }
}

fn text(screen: &Screen, row: usize) -> String {
    let row: String = (0..COLUMNS).map(|c| screen.at(row, c).unwrap().0).collect();
    row.trim_end().to_owned()
}

/// The rows down to the last that is not blank, after `output`, which came
/// in pieces of every size.
fn after(output: &str) -> String {
    let whole = shown(output, output.len().max(1));
    for step in [1, 2, 3, 7] {
        assert_eq!(shown(output, step), whole, "in pieces of {step}");
    }
    whole
}

fn shown(output: &str, step: usize) -> String {
    let screen = Screen::new();
    let mut board = Board::default();
    let mut vt = Vt::new(&mut board, &screen);
    output.as_bytes().chunks(step).for_each(|piece| vt.write(piece));
    let rows: Vec<_> = (0..HEIGHT).map(|r| text(&screen, r)).collect();
    rows.join("\n").trim_end().to_owned()
}

#[test]
fn text_and_the_cursor() {
    assert_eq!(after("one\r\ntwo\nthree\x08\x08X"), "one\ntwo\n   thrXe");
    assert_eq!(after("caf\u{e9} │█▅ \u{1f980}x e\u{301}"), "café │█▅ \u{fffd} x e");
    assert_eq!(
        after("\x1b[2;5Hab\x1b[Ac\x1b[2Bd\x1b[3De\x1b[1Gf\x1b[4dg"),
        "      c\n    ab\nf    e d\n g"
    );
    assert_eq!(after("a\tb\t\x08c\x1b[Zd"), "a       d      c");
    // The last column holds a character without a new line, till the next.
    let full = "x".repeat(COLUMNS);
    assert_eq!(after(&format!("{full}\r\nnext")), format!("{full}\nnext"));
    assert_eq!(after(&format!("{full}yz")), format!("{full}\nyz"));
    assert_eq!(after(&format!("\x1b[?7l{full}yz")), format!("{}z", &full[1..]));
    assert_eq!(after("ab\x1b[3bc"), "abbbbc");
    assert_eq!(after("\x1b(0lqk\x1b(B lq\x1b)0\x0ex\x0fx"), "┌─┐ lq│x");
}

#[test]
fn regions_and_what_is_erased() {
    let rows = "1\r\n2\r\n3\r\n4\r\n5";
    // A line feed at a region's end moves its rows alone.
    assert_eq!(after(&format!("{rows}\x1b[2;4r\x1b[4;1H\nx")), "1\n3\n4\nx\n5");
    assert_eq!(after(&format!("{rows}\x1b[2;4r\x1b[2;1H\x1bMx")), "1\nx\n2\n3\n5");
    assert_eq!(after(&format!("{rows}\x1b[2;4r\x1b[3;1H\x1b[Lx")), "1\n2\nx\n3\n5");
    assert_eq!(after(&format!("{rows}\x1b[2;4r\x1b[2;1H\x1b[2Mx")), "1\nx\n\n\n5");
    assert_eq!(after(&format!("{rows}\x1b[2;4r\x1b[S")), "1\n3\n4\n\n5");
    assert_eq!(after(&format!("{rows}\x1b[2;4r\x1b[2T")), "1\n\n\n2\n5");
    // Origin mode counts from the region.
    assert_eq!(
        after(&format!("{rows}\x1b[2;4r\x1b[?6h\x1b[9;1Hx\x1b[?6l\x1b[5;1Hy")),
        "1\n2\n3\nx\ny"
    );
    assert_eq!(after("abcdef\x1b[4D\x1b[2P"), "abef");
    assert_eq!(after("abcdef\x1b[4D\x1b[2@"), "ab  cdef");
    assert_eq!(after("abcdef\x1b[4D\x1b[2X"), "ab  ef");
    assert_eq!(after("abcdef\x1b[4D\x1b[4hXY\x1b[4lZ"), "abXYZdef");
    assert_eq!(after("abcdef\x1b[3D\x1b[1K"), "    ef");
    assert_eq!(after(&format!("{rows}\x1b[3;1H\x1b[J")), "1\n2");
    assert_eq!(after(&format!("{rows}\x1b[3;1H\x1b[1J")), "\n\n\n4\n5");
    assert_eq!(after(&format!("{rows}\x1b[?1049hvi\x1b[?1049lx")), "\n\n\n\n x");
    assert_eq!(after("\x1b[5;5H\x1b7\x1b[1;1Ha\x1b8b"), "a\n\n\n\n    b");
    // Strings are not text; what ends them is not either.
    assert_eq!(after("a\x1b]0;title\x07b\x1bP1$r\x1b\\c\x1b]4;0;?\x1b\\d"), "abcd");
}

#[test]
fn colours() {
    let screen = Screen::new();
    let mut board = Board::default();
    let mut vt = Vt::new(&mut board, &screen);
    let mut drawn = |sgr: &str| {
        vt.write(format!("\x1b[H\x1b[0m\x1b[{sgr}mx").as_bytes());
        let (_, fg, bg, under) = screen.at(0, 0).unwrap();
        (fg, bg, under)
    };
    assert_eq!(drawn(""), (0xccc, 0, false));
    assert_eq!(drawn("31;44"), (0xa00, 0x00a, false));
    assert_eq!(drawn("1;31"), (0xf55, 0, false));
    assert_eq!(drawn("91;107"), (0xf55, 0xfff, false));
    assert_eq!(drawn("7"), (0, 0xccc, false));
    assert_eq!(drawn("4;8"), (0, 0, true));
    assert_eq!(drawn("4;24"), (0xccc, 0, false));
    assert_eq!(drawn("4:3"), (0xccc, 0, true));
    assert_eq!(drawn("4;4:0"), (0xccc, 0, false));
    // Edit's, and the same with colons.
    assert_eq!(drawn("38;2;255;255;255;48;2;12;36;98"), (0xfff, 0x126, false));
    assert_eq!(drawn("38:2::255:128:0;48:2:12:36:98"), (0xf80, 0x126, false));
    assert_eq!(drawn("38;5;196;48;5;244"), (0xf00, 0x888, false));
    assert_eq!(drawn("38:5:21;58;2;1;2;3;4"), (0x00f, 0, true));
    // Erased cells have the colour behind the text.
    vt.write(b"\x1b[0;41m\x1b[2J");
    assert_eq!(screen.at(HEIGHT - 1, 5), Some((' ', 0xccc, 0xa00, false)));
}

/// What a program asks is answered once: here, or by the other terminal.
#[test]
fn questions() {
    let screen = Screen::new();
    for answers in [false, true] {
        let mut board = Board { answers, ..Board::default() };
        let mut vt = Vt::new(&mut board, &screen);
        vt.write(b"\x1b[7;12H\x1b[c\x1b[6n\x1b[5n");
        let mut got = [0; 64];
        let n = vt.read(&mut got[..4]);
        let n = n + vt.read(&mut got[n..]);
        let want: &[u8] = if answers { b"" } else { b"\x1b[?62;22c\x1b[07;12R\x1b[0n" };
        assert_eq!(got[..n].escape_ascii().to_string(), want.escape_ascii().to_string());
        // A sleep that would miss them does not begin.
        vt.write(b"\x1b[5n");
        vt.idle(None);
        assert_eq!(board.slept, u32::from(answers));
    }
}

#[test]
fn the_cursor_shows_unless_hidden() {
    let screen = Screen::new();
    let mut board = Board::default();
    let mut vt = Vt::new(&mut board, &screen);
    for (output, at) in [
        ("ab", Some((0, 2))),
        ("\x1b[?25l", None),
        ("\x1b[99;99H", None),
        ("\x1b[?25h", Some((HEIGHT - 1, COLUMNS - 1))),
        ("\x1bc", Some((0, 0))),
    ] {
        vt.write(output.as_bytes());
        assert_eq!(screen.cursor(), at, "{output:?}");
    }
}

/// The bar has its row here as on any terminal.
#[test]
fn the_bar_is_in_the_last_row() {
    let screen = Screen::new();
    let mut board = Board::default();
    let mut vt = Vt::new(&mut board, &screen);
    let mut bar = Bar::new(&mut vt, 520);
    bar.memory("vi", 25, 100);
    for n in 0..60 {
        bar.write(format!("line {n}\r\n").as_bytes());
    }
    assert!(text(&screen, ROWS).starts_with(" FREE RAM 300 KB of 520 KB ["));
    assert_eq!(text(&screen, ROWS - 2), "line 59");
    let (_, fg, bg, _) = screen.at(ROWS, 3).unwrap();
    assert_eq!((fg, bg), (0, 0xccc));
}

/// A kernel that has failed says why on a screen it wipes first.
#[test]
fn a_report_covers_the_screen() {
    let screen = Screen::new();
    let mut board = Board::default();
    Vt::new(&mut board, &screen).write(b"\x1b[41mold\x1b]unfinished");
    let place = AtomicU32::new(REPORT);
    let long = "y".repeat(100);
    let report = format!("\x1b[!p\x1b[0m\r\nmicro: panic\r\n{long}\r\n");
    report.bytes().for_each(|b| screen.report(&place, b));
    let rows: Vec<_> = (0..5).map(|r| text(&screen, r)).collect();
    assert_eq!(rows, ["", "micro: panic", &long[..80], &long[80..], ""]);
    assert_eq!(screen.cursor(), None);
    // Its first lines stay.
    (0..9000).for_each(|n| screen.report(&place, if n % 9 == 0 { b'\n' } else { b'z' }));
    assert_eq!(text(&screen, 1), "micro: panic");
}

/// xorshift64*.
struct Random(u64);

impl Random {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize
    }
}

/// Bytes at random, most of them within sequences with numbers of every
/// size: nothing panics (a debug build checks each sum), the cursor stays
/// on the screen, and afterwards a reset gives a terminal that works.
#[test]
fn hostile_output() {
    let mut r = Random(42);
    let numbers = ["", "0", "1", "2", "24", "25", "26", "80", "81", "255", "65535", "99999999999"];
    let screen = Screen::new();
    let mut board = Board::default();
    let mut vt = Vt::new(&mut board, &screen);
    let rounds = if cfg!(debug_assertions) { 60_000 } else { 400_000 };
    for round in 0..rounds {
        let mut piece = Vec::new();
        match r.next() % 8 {
            0 => piece.extend((0..r.next() % 200).map(|_| r.next() as u8)),
            1 => piece.extend([0x1b, 0x20 + (r.next() % 95) as u8, 0x20 + (r.next() % 95) as u8]),
            2 => piece.extend("\u{fffd}│\u{1f980}\u{301}é".as_bytes()),
            _ => {
                piece.extend(b"\x1b[");
                piece.extend([&b""[..], b"?", b">", b"!", b" "][r.next() % 40 % 5].iter());
                for _ in 0..r.next() % 25 {
                    piece.extend(numbers[r.next() % numbers.len()].bytes());
                    piece.push(if r.next().is_multiple_of(4) { b':' } else { b';' });
                }
                piece.push(0x40 + (r.next() % 63) as u8);
            }
        }
        vt.write(&piece);
        if let Some((row, column)) = screen.cursor() {
            assert!(row < HEIGHT && column < COLUMNS, "{row}, {column}");
        }
        if round % 1000 == 0 {
            vt.read(&mut [0; 9]);
        }
    }
    vt.write(b"\x18\x1bcwell\x1b[25;80Hx");
    assert_eq!(text(&screen, 0), "well");
    assert_eq!(text(&screen, HEIGHT - 1).trim(), "x");
    assert!((1..HEIGHT - 1).all(|row| text(&screen, row).is_empty()));
}

/// Keeps what stands on the screen whenever the kernel waits.
struct Watcher<'a>(&'a Screen, u64, Vec<Vec<String>>);

impl Platform for Watcher<'_> {
    fn now(&mut self) -> u64 {
        self.1
    }
    fn write(&mut self, _: &[u8]) {}
    fn idle(&mut self, until: Option<u64>) {
        self.2.push((0..HEIGHT).map(|row| text(self.0, row)).collect());
        self.1 = until.expect("the opening has an end");
    }
}

#[test]
fn the_fort_opens_it() {
    let screen = Screen::new();
    let mut watcher = Watcher(&screen, 0, Vec::new());
    let mut pool = vec![[0u8; PAGE]; 100];
    let mut cache = CodeCache::new();
    let machine = Machine {
        pool: &mut pool,
        cache: &mut cache,
        translator: None,
        ntdll: None,
        patience: None,
        log: "",
    };
    assert!(opening(&machine, &mut Vt::new(&mut watcher, &screen)));
    let (waited, shown) = (watcher.1, watcher.2);
    assert_eq!(waited, u64::from(demo::OPENING) * 10_000);
    let rows = shown.first().expect("it waits");
    let fort = include_str!("../../kernel/assets/fort.txt");
    let top = rows.iter().position(|r| !r.is_empty()).expect("a row");
    let column = rows[top].find('/').expect("the parapet");
    assert_eq!(column, (COLUMNS - 42) / 2);
    for (row, line) in rows[top..].iter().zip(fort.lines()) {
        assert_eq!(&row[column..], line);
    }
    assert!(rows.iter().any(|r| r.trim() == "gala micro"));
    assert!(rows[HEIGHT - 1].contains("FREE RAM 400 KB of 520 KB"), "{}", rows[HEIGHT - 1]);
    // And nothing of it is left for the program.
    assert!((0..ROWS).all(|row| text(&screen, row).is_empty()));
}

const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// The program's own output, on this terminal and on the tests' other one:
/// the same text after each of the scene's keys.
fn compare(scene: &demo::Scene, file: &[u8], windows: bool) {
    let keys = scene.run.keys;
    for steps in 0..keys.len() {
        let screen = Screen::new();
        let mut term = Term::new();
        let mut vt = Vt::new(&mut term, &screen);
        vt.write(format!("\x1b[1;{ROWS}r").as_bytes());
        let mut pool = vec![[0u8; PAGE]; 105];
        let mut script = Script::new(&mut vt, &keys[..steps]);
        let hello: &[u8] = b"This file was in flash.\nEdit me.\n";
        let ended = catch_unwind(AssertUnwindSafe(|| {
            if windows {
                let files = [("hello.txt", hello)];
                let mut kernel = Kernel::new(&mut pool, &mut script);
                kernel.dll(KERNEL32).args("hello.txt").files(&files);
                kernel.run("edit.exe", file);
            } else {
                let mut files = Store::<512>::new();
                files.add("/hello.txt", hello).unwrap();
                let start =
                    linux::Program { args: scene.run.args, ..linux::Program::new("vi", file) };
                linux::run(&mut pool, Default::default(), &mut script, &mut files, &start);
            }
        }));
        match ended {
            Err(e) if e.is::<Waiting>() => {}
            Err(e) => resume_unwind(e),
            Ok(()) => panic!("{} ended after {steps} steps", scene.program),
        }
        let theirs: Vec<_> = (0..ROWS).map(|r| term.row(r).trim_end().to_owned()).collect();
        let ours: Vec<_> = (0..ROWS).map(|r| text(&screen, r)).collect();
        assert_eq!(ours, theirs, "{} after {steps} steps", scene.program);
        assert!(ours.iter().any(|r| !r.is_empty()), "nothing after {steps} steps");
    }
}

#[test]
fn the_demonstration_shows_as_on_another_terminal() {
    for scene in demo::SCENES {
        let windows = scene.program.ends_with(".exe");
        let (variable, file) = if windows {
            ("GALA_EDIT_EXE", "programs/edit/edit.exe")
        } else {
            ("GALA_MICRO_BUSYBOX", "../target/micro/busybox")
        };
        let named = std::env::var_os(variable);
        let path = named.unwrap_or_else(|| format!("{HERE}/{file}").into());
        match std::fs::read(&path) {
            Ok(file) => compare(scene, &file, windows),
            Err(_) => eprintln!("skipped: there is no {path:?} ({variable})"),
        }
    }
}
