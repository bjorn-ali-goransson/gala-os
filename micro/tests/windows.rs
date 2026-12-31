//! Programs with windows, and what the monitor has around those without:
//! the real DLL (`micro/dlls/windows.dll`), typed at as by a terminal.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

mod common;
#[path = "common/processor.rs"]
mod processor;
#[path = "common/shot.rs"]
mod shot;

use common::{Call, DATA, Rng, SCRIPT, TABLE, call, program};
use gala_micro::demo;
use gala_micro::gfx::TilePage;
use gala_micro::jit::{Code, Jit, Translator};
use gala_micro::kernel::{KERNEL32, Kernel, Outcome, Platform};
use gala_micro::linux;
use gala_micro::mem::{CodeCache, PAGE, Page};
use gala_micro::picture::Picture;
use gala_micro::pointer::follow;
use gala_micro::store::Store;
use gala_micro::title::Watch;
use gala_micro::vt::{Screen, Vt};
use shot::Tiles;
use std::collections::VecDeque;

const TEST: &[u8] = include_bytes!("../dlls/micro_gui_test.exe");
const MINES: &[u8] = include_bytes!("../programs/mines/mines.exe");
const EDIT: &[u8] = include_bytes!("../programs/edit/edit.exe");
/// The board's with graphics (`BOARD_PAGES`), or fewer.
const PAGES: usize = 99;

/// A board: time goes on when nothing runs, and then a key comes.
struct Board {
    now: u64,
    screen: &'static Screen,
    tiles: Tiles,
    keys: VecDeque<&'static str>,
    /// Idle since the last key.
    waited: u32,
    log: String,
    /// What the program wrote.
    output: String,
    /// The screen's title bar and text before each key, and each picture's
    /// pixels.
    titles: Vec<String>,
    texts: Vec<String>,
    shots: Vec<Vec<u16>>,
    stopped: bool,
    /// What a person does while the program works, one thing a look, and
    /// where the pointer was at each.
    ahead: VecDeque<&'static str>,
    pointer: Vec<Option<(usize, usize)>>,
}

impl Board {
    fn new(keys: &[&'static str]) -> Self {
        Board {
            now: 0,
            screen: Box::leak(Box::new(Screen::new())),
            tiles: Tiles::default(),
            keys: keys.iter().copied().collect(),
            waited: 0,
            log: String::new(),
            output: String::new(),
            titles: Vec::new(),
            texts: Vec::new(),
            shots: Vec::new(),
            stopped: false,
            ahead: VecDeque::new(),
            pointer: Vec::new(),
        }
    }
}

fn title(screen: &Screen) -> String {
    (0..80).map(|n| screen.title_at(n).unwrap().0).collect()
}

fn text(screen: &Screen) -> String {
    let row = |r| (0..80).map(|c| screen.at(r, c).unwrap().0).collect::<String>();
    (0..25).map(|r| row(r).trim_end().to_owned() + "\n").collect()
}

impl Platform for Board {
    fn now(&mut self) -> u64 {
        self.now += 10;
        self.now
    }
    fn write(&mut self, bytes: &[u8]) {
        self.output += &String::from_utf8_lossy(bytes);
    }
    fn log(&mut self, bytes: &[u8]) {
        self.log += std::str::from_utf8(bytes).unwrap();
    }
    fn idle(&mut self, until: Option<u64>) {
        let next = self.now + 100_000;
        self.now = until.map_or(next, |u| u.clamp(self.now, next));
        self.waited += 1;
        if self.waited == 30 {
            self.titles.push(title(self.screen));
            if self.screen.has_picture() {
                self.shots.push(shot::shot(self.screen, &self.tiles.0));
            } else {
                self.texts.push(text(self.screen));
            }
        }
        // Nobody types any more: the program goes on for as long as a
        // console that is closed waits, and is then ended.
        self.stopped = self.waited > 800 && self.keys.is_empty();
    }
    fn read(&mut self, buf: &mut [u8]) -> usize {
        if self.waited < 30 {
            return 0;
        }
        let Some(key) = self.keys.pop_front() else { return 0 };
        self.waited = 0;
        buf[..key.len()].copy_from_slice(key.as_bytes());
        key.len()
    }
    fn read_ahead(&mut self, buf: &mut [u8]) -> usize {
        if self.waited == 0 {
            let p = Picture::of(self.screen).unwrap();
            let tip = (0..480).find_map(|y| Some((p.pointer(y)?.0, y)));
            self.pointer.push(tip);
        }
        let Some(done) = self.ahead.pop_front() else { return 0 };
        buf[..done.len()].copy_from_slice(done.as_bytes());
        done.len()
    }
    fn stopped(&mut self) -> bool {
        self.stopped
    }
    fn screen(&mut self) -> Option<&'static Screen> {
        Some(self.screen)
    }
    fn tiles<'a>(&mut self, _: &'a mut Page) -> Option<&'a TilePage> {
        Some(self.tiles.page())
    }
    fn untile(&mut self) {
        self.tiles.0.clear();
    }
}

fn run(name: &str, exe: &[u8], args: &str, keys: &[&'static str]) -> (Outcome, Board) {
    let mut board = Board::new(keys);
    let outcome = run_on(&mut board, PAGES, name, exe, args);
    (outcome, board)
}

fn run_on(board: &mut Board, pages: usize, name: &str, exe: &[u8], args: &str) -> Outcome {
    let mut pool = vec![[0u8; PAGE]; pages];
    let mut cache = Box::new(CodeCache::new());
    let screen = board.screen;
    let mut vt = Vt::new(board, screen);
    let mut kernel = Kernel::new(&mut pool, &mut vt).limit(200_000_000);
    kernel.code(Code::cached(&mut cache));
    kernel.dll(KERNEL32).args(args);
    kernel.run(name, exe)
}

const NAME: &str = "micro_gui_test.exe";

#[test]
fn windows_do_as_on_windows() {
    let (outcome, board) = run(NAME, TEST, "", &[]);
    assert!(board.output.contains("micro_gui_test: ok"), "{}", board.output);
    assert_eq!((outcome.status, outcome.gaps), (0, 0), "{}", board.log);
}

/// Each box's answer: Enter is the default button, a letter its button,
/// Escape is Cancel - or the OK that is alone, or nothing without either.
#[test]
fn message_boxes() {
    for (keys, answers) in [
        (["\r", "\x1b", "n", "\r"], [1, 7, 2]),
        (["\x1b", "\t", "\r", "\x1b"], [1, 7, 2]),
        (["\x1b[1;3S", "y", "\t", "\r"], [1, 6, 1]),
    ] {
        let (outcome, board) = run(NAME, TEST, "box", &keys);
        let lines: Vec<_> = board.output.lines().filter(|l| l.starts_with("answer")).collect();
        assert_eq!(lines, answers.map(|n| format!("answer {n:03}")), "{keys:?} {}", board.log);
        assert_eq!((outcome.status, outcome.gaps), (0, 0));
        assert!(board.shots.len() == 4 && board.shots[0] != board.shots[2]);
    }
}

const ALT_F4: &str = "\x1b[1;3S";
const CONTROL_C_EXIT: u32 = 0xc000_013a;

/// The console's end: the program's handlers are asked, the last one
/// first, and it is over.
#[test]
fn a_console_is_closed() {
    // The X is at 616 to 639, 32 to 47: a pixel beside it closes nothing.
    let beside = ["\x1b[<0;616;40M", "\x1b[<0;617;32M", "\x1b[<0;617;49M", "\x1b[<2;630;40M"];
    let mut keys = beside.to_vec();
    for last in [ALT_F4, "\x1b[<0;617;33M", "\x1b[<0;640;48M"] {
        keys.push(last);
        let (outcome, board) = run(NAME, TEST, "close", &keys);
        let shown = text(board.screen);
        assert!(shown.contains("asked first; closed: 002"), "{shown}{}", board.log);
        assert_eq!((outcome.status, outcome.gaps), (CONTROL_C_EXIT, 0));
        assert_eq!(board.titles.len(), keys.len());
        assert!(board.log.contains("its console is closed"));
        keys.pop();
    }
}

#[test]
fn the_title_bar_of_text() {
    let (outcome, board) = run("edit.exe", EDIT, "new.txt", &["a", ALT_F4]);
    assert_eq!(outcome.status, CONTROL_C_EXIT, "{}", board.log);
    // The program's name until it gives a title of its own.
    let bar = |text: &str| format!(" {text:<76} × ");
    assert_eq!(board.titles.last(), Some(&bar("● new.txt - edit")), "{:?}", board.titles);
    assert_eq!(title(board.screen), " ".repeat(80), "nothing runs any more");
    // No row of the text was lost for it.
    assert!(board.texts[0].lines().next().unwrap().contains("File"), "{}", board.texts[0]);
}

fn vi(keys: &[&'static str]) -> Option<(Outcome, Board)> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/micro/busybox");
    let path = std::env::var("GALA_MICRO_BUSYBOX").unwrap_or(path.into());
    let Ok(file) = std::fs::read(&path) else {
        println!("skipped: there is no {path} (micro/busybox.sh makes it)");
        return None;
    };
    let mut board = Board::new(keys);
    let mut pool = vec![[0u8; PAGE]; PAGES];
    let screen = board.screen;
    let mut vt = Vt::new(&mut board, screen);
    let mut files = Store::<8>::new();
    let args = ["vi", "x"];
    let program = linux::Program { args: &args, ..linux::Program::new("vi", &file) };
    let outcome = linux::run(&mut pool, Code::default(), &mut vt, &mut files, &program);
    Some((outcome, board))
}

#[test]
fn a_linux_program_hears_of_it_too() {
    let Some((outcome, board)) = vi(&["i", ALT_F4]) else { return };
    assert_eq!((outcome.status, outcome.gaps), (128 + 1, 0), "{}", board.log); // SIGHUP
    assert!(board.titles[0].starts_with(" vi  ") && board.titles[0].ends_with("× "));
}

fn mines(pages: usize, keys: &[&'static str]) -> (Outcome, Board) {
    let mut board = Board::new(keys);
    let outcome = run_on(&mut board, pages, "mines.exe", MINES, demo::MINES.args[0]);
    (outcome, board)
}

/// Every way out of Mines, and that a pointer and keys do the same.
#[test]
fn mines_is_played_and_closed() {
    let click = "\x1b[<0;320;240M\x1b[<0;320;240m";
    let right_twice = "\x1b[C\x1b[C\x1b[B\x1b[B\x1b[B";
    let keys: [&[&'static str]; 5] = [
        &[right_twice, "\r", "q"],
        &[click, ALT_F4],
        &["\x1b[<0;630;8M\x1b[<0;630;8m"],
        &["\x1b[21~", "g", "x"],
        // About, its OK, then the menu with the pointer.
        &["\x1b[21~", "h", "a", "\r", "\x1b[<0;20;24M\x1b[<0;20;24m", "x"],
    ];
    for keys in keys {
        let (outcome, board) = mines(PAGES, keys);
        assert_eq!((outcome.status, outcome.gaps), (0, 0), "{keys:?}: {}", board.log);
        assert!(board.log.contains(", 0 refused"), "{}", board.log);
        assert_eq!(board.shots.len(), keys.len());
        let changed = board.shots.windows(2).filter(|w| w[0] != w[1]).count();
        assert!(changed + 1 >= keys.len().min(3), "{keys:?}: {changed} pictures changed");
    }
}

/// The demonstration's game: a square opened, a flag, another one, the X.
#[test]
fn the_demonstrations_game() {
    let keys = demo::MINES.keys.iter().map(|k| std::str::from_utf8(k.1).unwrap());
    let (outcome, board) = mines(PAGES, &keys.collect::<Vec<_>>());
    assert_eq!((outcome.status, outcome.gaps), (0, 0), "{}", board.log);
    assert_eq!(board.shots.len(), demo::MINES.keys.len());
    assert!(board.shots.windows(2).all(|w| w[0] != w[1]));
    // The game's own colours, not the nearest of what others left of the 16:
    // the squares 1, 2, 3 and a flag, by column and row.
    let last = board.shots.last().unwrap();
    for (what, square, colour) in [
        ("1", (1, 2), 0x00f),
        ("2", (3, 2), 0x070),
        ("3", (3, 5), 0xf00),
        ("the flag", (4, 2), 0xf00),
    ] {
        let (left, top) = (163 + 34 * square.0, 83 + 34 * square.1);
        let of = (top..top + 34).flat_map(|y| &last[640 * y + left..][..34]);
        let n = of.filter(|&&c| c == colour).count();
        assert!(n > 20, "{what}: {n} pixels of {colour:03x}");
    }
    // The icon: red, green and blue in the bar's first 16 columns, and
    // nothing of the bar on its left, above or below.
    let bar = last[640 * 8 + 18];
    assert!((0..16).all(|n| last[640 * n] != bar && last[n] != bar && last[640 * 15 + n] != bar));
    for colour in [0xf00, 0x0f0, 0x00f] {
        assert!((0..16).any(|y| last[640 * y..][..16].contains(&colour)), "{colour:03x}");
    }
}

/// With less and less RAM it goes without parts of the picture or ends;
/// both are said, and nothing else happens.
#[test]
fn mines_with_too_little_ram() {
    let (_, whole) = mines(PAGES, &["q"]);
    let mut kinds = [0; 3];
    for pages in [20, 34, 38, 41, 44, 47, 60] {
        let (outcome, board) = mines(pages, &["q"]);
        let kind = if outcome.status != 0 {
            // Told that there is none by its heap, it ends itself.
            let why = ["no RAM for ", "out of memory", "not started"];
            assert!(why.iter().any(|w| board.log.contains(w)), "{pages}: {}", board.log);
            0
        } else if board.log.contains("no RAM for a part of the picture") {
            assert!(!board.log.contains(", 0 refused"), "{}", board.log);
            1
        } else {
            assert!(board.shots[0] == whole.shots[0], "{pages} pages");
            2
        };
        kinds[kind] += 1;
    }
    assert!(kinds.iter().all(|&n| n > 0), "{kinds:?}");
}

/// The pointer moves while the program works and does not look (Mines makes
/// its board), and a click among the movements is the program's later.
#[test]
fn the_pointer_moves_at_once() {
    let mut board = Board::new(&["q"]);
    let moves = (0..40).map(|n| &*format!("\x1b[<35;{};{}M", 11 + 8 * n, 101 + n).leak());
    let click = "\x1b[<0;320;240M\x1b[<0;320;240m";
    board.ahead = moves.chain([click, "\x1b[<35;701;999M"]).collect();
    let outcome = run_on(&mut board, PAGES, "mines.exe", MINES, demo::MINES.args[0]);
    assert_eq!((outcome.status, outcome.gaps), (0, 0), "{}", board.log);
    assert!(board.pointer.starts_with(&[None, Some((10, 100)), Some((18, 101))]));
    assert!(board.pointer.contains(&Some((319, 239))), "{:?}", board.pointer);
    // Not beyond the monitor's last pixel.
    assert_eq!(board.pointer.last(), Some(&Some((639, 479))));
    // The click opened a square: this is not the board untouched.
    let (_, untouched) = mines(PAGES, &["q"]);
    assert!(board.shots[0] != untouched.shots[0]);
}

/// Of movements that wait the last one stays; whatever is between two
/// movements keeps them apart.
#[test]
fn movements_become_one() {
    let check = |typed: &str, left: &str, place: Option<(u16, u16)>| {
        let mut bytes = typed.as_bytes().to_vec();
        let mut len = bytes.len();
        assert_eq!(follow(&mut bytes, &mut len), place, "{typed:?}");
        assert_eq!(std::str::from_utf8(&bytes[..len]), Ok(left));
        // Byte by byte it is the same in the end.
        let (mut slow, mut len) = ([0; 200], 0);
        for b in typed.bytes() {
            slow[len] = b;
            len += 1;
            follow(&mut slow, &mut len);
        }
        assert_eq!(std::str::from_utf8(&slow[..len]), Ok(left));
    };
    let m = |n: u32| format!("\x1b[<35;{n};7M");
    let (a, b, c) = (m(1), m(20), m(300));
    check("", "", None);
    check("abc\x1b[A\x1b", "abc\x1b[A\x1b", None);
    check(&a, &a, Some((1, 7)));
    check(&format!("{a}{b}{c}"), &c, Some((300, 7)));
    check(&format!("x{a}{b}\r{a}{c}"), &format!("x{b}\r{c}"), Some((300, 7)));
    // A button between them, one held from the second on, half a report.
    let (down, held) = ("\x1b[<0;20;7M", "\x1b[<32;21;7M");
    check(&format!("{a}{down}{b}"), &format!("{a}{down}{b}"), Some((20, 7)));
    check(&format!("{a}{b}{held}{held}"), &format!("{b}{held}"), Some((21, 7)));
    check(&format!("{a}{b}\x1b[<35;4"), &format!("{b}\x1b[<35;4"), Some((20, 7)));
    // The wheel turns as often as it turned.
    let wheel = "\x1b[<65;9;9M";
    check(&format!("{wheel}{wheel}"), &format!("{wheel}{wheel}"), Some((9, 9)));
}

/// The largest of the game's own boards, 30 by 16 with 99 mines, on the
/// board's RAM: with pages to spare, as the game made from the menu and as
/// the one the program starts with, and with nothing of its picture missing.
#[test]
fn the_largest_board() {
    let click = |b: u32, x: u32, y: u32| format!("\x1b[<{b};{x};{y}M\x1b[<{b};{x};{y}m");
    let clicks = [click(0, 320, 210), click(2, 284, 107), click(0, 303, 107)];
    let clicks = clicks.map(|c| &*c.leak());
    let menu = ["\x1b[21~", "t", "\x1b[B\x1b[B\x1b[B\x1b[B", "\r", clicks[0]];
    for (game, keys) in [("30x16n99#gala", &clicks[..]), (demo::MINES.args[0], &menu)] {
        let mut board = Board::new(keys);
        let outcome = run_on(&mut board, PAGES, "mines.exe", MINES, game);
        assert_eq!(outcome.gaps, 0, "{}", board.log);
        assert!(board.log.contains(", 0 refused"), "{}", board.log);
        assert!(!board.log.contains("no RAM for"), "{}", board.log);
        println!("{game}: {} of {PAGES} pages", outcome.pages);
        assert!(outcome.pages + 6 <= PAGES, "{} pages", outcome.pages);
        // Each click shows something, and the first opens squares: a blue 1.
        assert!(board.shots.windows(2).all(|w| w[0] != w[1]));
        assert!(board.shots.last().unwrap().iter().filter(|&&c| c == 0x00f).count() > 100);
    }
}

/// Tiles take the page frames that translated code is in before anything
/// is refused: with as few pages as the program needs without a
/// translator, nothing changes with one.
#[test]
fn tiles_go_before_translated_code() {
    let fewest = (30..60).find(|&pages| {
        let (outcome, board) = mines(pages, &["q"]);
        outcome.status == 0 && board.log.contains(", 0 refused")
    });
    let fewest = fewest.unwrap();
    let (_, plain) = mines(fewest, &["q"]);
    let mut board = Board::new(&["q"]);
    let (mut pool, mut cache) = (vec![[0u8; PAGE]; fewest], Box::new(CodeCache::new()));
    let (mut jit, mut processor) = (Box::new(Jit::new()), processor::Simulated::default());
    let screen = board.screen;
    let mut vt = Vt::new(&mut board, screen);
    let mut kernel = Kernel::new(&mut pool, &mut vt).limit(200_000_000);
    let translator = Some(Translator { jit: &mut jit, processor: &mut processor });
    kernel.code(Code { cache: Some(&mut cache), translator });
    kernel.dll(KERNEL32).args(demo::MINES.args[0]);
    let outcome = kernel.run("mines.exe", MINES);
    assert_eq!((outcome.status, outcome.gaps), (0, 0), "{fewest} pages: {}", board.log);
    assert!(board.log.contains(", 0 refused"), "{}", board.log);
    assert!(board.shots[0] == plain.shots[0]);
    let taken = board.log.split_once(" frames taken").unwrap().0.rsplit(' ').next().unwrap();
    assert!(taken.parse::<u32>().unwrap() > 0, "{}", board.log);
}

/// GalaMicroGui with anything: it answers, and the console closes on
/// whatever address it was given.
#[test]
fn hostile_calls() {
    const NUMBERS: [i32; 20] = [
        0,
        0,
        0,
        1,
        1,
        2,
        3,
        4,
        7,
        16,
        100,
        640,
        464,
        0x7fff,
        -1,
        -1,
        -5,
        -0x8000,
        i32::MIN,
        i32::MAX,
    ];
    const BLOCKS: u64 = 3 * SCRIPT;
    let mut drawn = 0;
    for seed in 0..60 {
        let mut rng = Rng::new(seed);
        let mut calls: Vec<Call> = vec![call(0x7e00, &[0, DATA, 0, 0])];
        let mut blocks = vec![0u8; SCRIPT as usize];
        for word in blocks.as_chunks_mut::<4>().0 {
            let n = if rng.one_in(3) { rng.next() as i32 & 0xff_ffff } else { rng.pick(&NUMBERS) };
            *word = n.to_le_bytes();
        }
        // Half of them somewhere on a surface that may be there.
        for block in blocks.as_chunks_mut::<72>().0 {
            if rng.one_in(2) {
                let start = [rng.below(3) as i32, 0, 0, 640, 464];
                for (n, to) in block.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                    let near = rng.below(700) as i32 - 60;
                    *to = start.get(n).copied().unwrap_or(near).to_le_bytes();
                }
            }
        }
        for n in 0..200 {
            let what = if n < 4 { 8 } else { rng.below(15) };
            let at = |rng: &mut Rng| match rng.below(12) {
                0 => rng.next(),
                1 => u64::MAX - 8,
                2 => 0,
                _ => TABLE + BLOCKS + 72 * rng.below(SCRIPT / 72),
            };
            let count = if rng.one_in(4) { rng.next() } else { rng.below(20) };
            calls.push(call(0x7e00, &[what, at(&mut rng), at(&mut rng), count]));
        }
        // NtReadFile of the console, for its end to come.
        let read = [0, 0, 0, 0, DATA + 0x3000, DATA + 0x3100, 16];
        calls.push(call(6, &read));
        let mut exe = program(&calls);
        // The second section is the table; a block has to be memory that an
        // answer can go to.
        exe[0x188 + 40 + 36..][..4].copy_from_slice(&common::RW.to_le_bytes());
        let raw = u32::from_le_bytes(exe[0x188 + 40 + 20..][..4].try_into().unwrap()) as usize;
        exe[raw + BLOCKS as usize..][..blocks.len()].copy_from_slice(&blocks);
        let mut board = Board::new(&[ALT_F4]);
        let pages = 30 + 3 * (seed as usize % 20);
        run_on(&mut board, pages, "hostile.exe", &exe, "");
        assert!(board.log.contains("hostile.exe: exit"), "{seed}");
        drawn += u32::from(!board.log.contains(": 0 tiles at most"));
        assert_eq!(title(board.screen), " ".repeat(80));
    }
    assert!(drawn > 30, "{drawn}");
}

/// What a terminal can send between other bytes, and what it cannot.
#[test]
fn the_watch_sees_only_whole_sequences() {
    let count = |bytes: &[u8]| {
        let mut watch = Watch::NEW;
        bytes.iter().filter(|&&b| watch.closes(b)).count()
    };
    assert_eq!(count(b"abc\x1b[1;3Sdef\x1b\x1b[1;3S"), 2);
    let others = ["[1;3S", "\x1bO1;3S", "\x1b[1;4S", "\x1b[1;3S".trim_end_matches('S')];
    others.iter().for_each(|o| assert_eq!(count(o.as_bytes()), 0, "{o:?}"));
    assert_eq!(count(b"\x1b[1;3;1S\x1b[S\x1b[<0;630;40m\x1b[<0;30;3M\x1b[<65536;630;40M"), 0);
    let mut rng = Rng::new(7);
    for _ in 0..20_000 {
        let bytes: Vec<u8> =
            (0..40).map(|_| b"\x1b[<0123456789;MmSx"[rng.next() as usize % 18]).collect();
        count(&bytes);
    }
}
