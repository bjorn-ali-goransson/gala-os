//! gala micro in a browser tab (docs/GALA_MICRO.md "In the browser"): what
//! `micro/src/board` is on a Pico 2 W. The kernel, the demonstration, the
//! terminal and the drawing of the monitor's lines are the library's; here
//! are its `Platform`, the frame of those lines and the round of programs.
//!
//! The module runs in a Worker of its own (wasm/js/micro-worker.mjs) and
//! `run` never returns: it sleeps in `wait`, where the page's input wakes
//! it. Programs' code is the interpreter's: the translator makes Thumb-2.
//!
//! The page asks for a program through `wanted`, which ends the one that
//! runs. A program the visitor chose has no script and no time limit.

// Hosted code: the kernel's rules for allocation do not apply.
#![cfg_attr(not(target_arch = "wasm32"), allow(unused))]
#![deny(clippy::undocumented_unsafe_blocks)]

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
use gala_micro::demo::{self, Run};
use gala_micro::dvi::{self, HEAD, Line, Send};
use gala_micro::font::CODES;
use gala_micro::gfx::TilePage;
use gala_micro::kernel::Platform;
use gala_micro::kernel::status::STOPPED;
use gala_micro::mem::{CodeCache, PAGE, Page};
use gala_micro::picture::{self, GLYPH, Picture};
use gala_micro::show::{self, CLEAN, Drive, Machine, Program};
use gala_micro::vt::{self, Screen};
use gala_micro::{BOARD_PAGES, bar::Bar};

#[link(wasm_import_module = "page")]
unsafe extern "C" {
    /// Milliseconds, never going back; it stands still while the tab is
    /// hidden.
    safe fn now() -> f64;
    /// Sleeps so many milliseconds (infinity: for ever), or until there is
    /// input, a wish of the page's, or no reason.
    safe fn wait(ms: f64);
    /// What the visitor asked for and did not get yet: 0 nothing, 1 the
    /// demonstration, n + 2 program n. Cheap.
    safe fn wanted() -> u32;
    /// The same, and it counts as given.
    safe fn take_wanted() -> u32;
    /// What runs, as `wanted` has it, or 0.
    safe fn running(what: u32);
    /// Typed bytes into this memory: how many.
    fn read(to: *mut u8, room: usize) -> usize;
    /// The next event of the pointer's: button and movement as in xterm's
    /// reports, x and y in the monitor's pixels, and whether it is pressed.
    fn pointer(to: *mut [u32; 4]) -> u32;
    /// These rows of the picture changed (RGBA), and this is its text;
    /// `windows`: a program's window is up, which has a pointer of its own.
    fn present(
        pixels: *const u32,
        first: usize,
        rows: usize,
        windows: bool,
        text: *const u8,
        len: usize,
    );
    fn log(text: *const u8, len: usize);
    /// The kernel failed; the module traps next.
    fn died(text: *const u8, len: usize);
}

/// 100 ns to a millisecond.
const MS: f64 = 10_000.0;
/// Between two frames, and for half a blink of the cursor (100 ns).
const FRAME: u64 = 16 * 10_000;
const BLINK: u64 = 533 * 10_000;

/// The programs in the order of the page's numbers.
const NAMES: [&str; 3] = ["edit.exe", "busybox", "mines.exe"];
static FILES: [std::sync::OnceLock<&'static [u8]>; 3] = [const { std::sync::OnceLock::new() }; 3];

/// Their runs when the visitor chooses them.
const RUNS: [Run; 3] = [
    Run { args: &[demo::EDITED], keys: &[] },
    Run { args: &["vi", demo::EDITED], keys: &[] },
    Run { args: &[], keys: &[] },
];

fn program(n: usize) -> Option<Program<'static>> {
    let file = FILES.get(n)?.get()?;
    Some(Program { name: NAMES[n], file })
}

static SCREEN: Screen = Screen::new();

/// The program's pages: words, as a page can become the picture's tiles.
#[repr(C, align(4096))]
struct Pool(UnsafeCell<[Page; BOARD_PAGES]>);

// SAFETY: `run` alone takes it, once, on the module's one thread.
unsafe impl Sync for Pool {}

static POOL: Pool = Pool(UnsafeCell::new([[0; PAGE]; BOARD_PAGES]));

struct Tab {
    line: Line,
    pixels: Vec<u32>,
    text: String,
    drawn: u64,
    /// When the last sleep ended.
    woke: u64,
    /// The cursor does not blink.
    still: bool,
    /// Pages that hold tiles, the pool's last first, and where the last
    /// one ends.
    tiles: (usize, *mut u8),
    modes: Modes,
}

/// Whether the program asked the terminal for the mouse (DECSET 1000,
/// 1002, 1003), followed through what it writes.
#[derive(Default)]
struct Modes {
    seen: u8,
    number: u32,
    asked: bool,
    mouse: bool,
}

impl Modes {
    fn follow(&mut self, b: u8) {
        self.seen = match (self.seen, b) {
            (_, 0x1b) => 1,
            (1, b'[') => 2,
            (2, b'?') => {
                (self.number, self.asked) = (0, false);
                3
            }
            (3, b'0'..=b'9') => {
                self.number = self.number.saturating_mul(10).saturating_add(u32::from(b - b'0'));
                3
            }
            (3, b';' | b'h' | b'l') => {
                self.asked |= matches!(self.number, 1000 | 1002 | 1003);
                self.number = 0;
                if b != b';' && self.asked {
                    self.mouse = b == b'h';
                }
                if b == b';' { 3 } else { 0 }
            }
            _ => 0,
        };
    }
}

impl Tab {
    fn new(still: bool) -> Self {
        Tab {
            line: dvi::line(),
            pixels: vec![0; dvi::WIDTH * dvi::HEIGHT],
            text: String::new(),
            drawn: 0,
            woke: 0,
            still,
            tiles: (0, core::ptr::null_mut()),
            modes: Modes::default(),
        }
    }

    /// A frame of the monitor's, line by line as its processor draws it.
    fn draw(&mut self, now: u64) {
        self.drawn = now;
        let picture = SCREEN.has_picture();
        let (count, end) = self.tiles;
        let tiles: &[AtomicU32] = if count == 0 {
            &[]
        } else {
            // SAFETY: the pages `tiles` was given since the last `untile`,
            // one after another and aligned; whoever writes them has them as
            // atomic words, too.
            unsafe {
                let first = end.sub(count * PAGE).cast::<AtomicU32>();
                core::slice::from_raw_parts(first, count * PAGE / 4)
            }
        };
        let cursor = self.still || (now / BLINK).is_multiple_of(2);
        let (mut first, mut last) = (usize::MAX, 0);
        for (y, row) in self.pixels.chunks_exact_mut(dvi::WIDTH).enumerate() {
            match dvi::send(dvi::LINES - dvi::HEIGHT + y, picture) {
                Send::Text(y) => dvi::draw(&SCREEN, y, cursor, &self.line),
                Send::Picture(y) => dvi::draw_picture(&SCREEN, y, &self.line, tiles),
                Send::Same(_) => self.line[HEAD..].iter().for_each(|w| w.store(0, Relaxed)),
            }
            let mut changed = false;
            for (two, word) in row.as_chunks_mut::<2>().0.iter_mut().zip(&self.line[HEAD..]) {
                let word = word.load(Relaxed);
                let new = [colour(word), colour(word >> 16)];
                changed |= *two != new;
                *two = new;
            }
            if changed {
                (first, last) = (first.min(y), y);
            }
        }
        if first <= last {
            self.read_text(picture);
            // SAFETY: both live across the call, which reads them.
            unsafe {
                let text = self.text.as_bytes();
                let rows = last + 1 - first;
                present(self.pixels.as_ptr(), first, rows, picture, text.as_ptr(), text.len());
            }
        }
    }

    /// The characters on the monitor: for those who do not see it, and for
    /// tests.
    fn read_text(&mut self, picture: bool) {
        self.text.clear();
        let mut end = |row: &mut dyn Iterator<Item = char>| {
            self.text.extend(row);
            self.text.truncate(self.text.trim_end_matches([' ', '\u{a0}']).len());
            self.text.push('\n');
        };
        if let (true, Some(p)) = (picture, Picture::of(&SCREEN)) {
            for row in 0..=picture::ROWS {
                end(&mut (0..picture::COLUMNS).map(|column| {
                    let entry = p.entry(column, row);
                    let code =
                        (usize::from(entry & 0xff)).checked_sub(1).and_then(|n| CODES.get(n));
                    let c =
                        code.filter(|_| entry & GLYPH != 0).and_then(|&c| char::from_u32(c.into()));
                    c.unwrap_or(' ')
                }));
            }
            return;
        }
        end(&mut (0..gala_micro::COLUMNS).filter_map(|n| Some(SCREEN.title_at(n)?.0)));
        for row in 0..vt::HEIGHT {
            end(&mut (0..gala_micro::COLUMNS).filter_map(|n| Some(SCREEN.at(row, n)?.0)));
        }
    }

    /// The pointer's next event as the terminal reports it: pixels to a
    /// program with a picture and on the title bar (`title`), else the
    /// character's place, to a program that asked.
    fn point(&mut self, buf: &mut [u8]) -> usize {
        use std::io::Write;
        let mut e = [0; 4];
        // SAFETY: `pointer` writes the four numbers.
        while unsafe { pointer(&mut e) } != 0 {
            let [button, x, y, pressed] = e;
            let end = if pressed != 0 { 'M' } else { 'm' };
            let top = dvi::BORDER as u32 + 16;
            let wheel = button & 64 != 0;
            let (x, y) = if SCREEN.has_picture() {
                if wheel {
                    continue;
                }
                (x, y)
            } else if y < top {
                if button != 0 {
                    continue;
                }
                (x, y)
            } else if self.modes.mouse && button != 35 {
                (x / 8 + 1, (y - top) / 16 + 1)
            } else {
                continue;
            };
            let mut to = &mut buf[..];
            let room = to.len();
            // What does not fit in the kernel's buffer is let go.
            if write!(to, "\x1b[<{button};{x};{y}{end}").is_ok() {
                return room - to.len();
            }
        }
        0
    }
}

/// 12 bits, red first, as a canvas has them.
fn colour(pixel: u32) -> u32 {
    let part = |shift: u32| (pixel >> shift & 15) * 0x11;
    0xff00_0000 | part(0) << 16 | part(4) << 8 | part(8)
}

impl Platform for Tab {
    fn now(&mut self) -> u64 {
        (now() * MS) as u64
    }
    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|&b| self.modes.follow(b));
    }
    fn log(&mut self, bytes: &[u8]) {
        // SAFETY: `log` reads the bytes and is done with them.
        unsafe { log(bytes.as_ptr(), bytes.len()) };
    }
    /// Never sleeps longer than to the next frame without having drawn what
    /// there is: programs draw in the picture without a word.
    fn idle(&mut self, until: Option<u64>) {
        let now = self.now();
        let next = if now >= self.drawn + FRAME {
            self.draw(now);
            let blinks = SCREEN.cursor().is_some() && !self.still && !SCREEN.has_picture();
            blinks.then_some((now / BLINK + 1) * BLINK)
        } else {
            Some(self.drawn + FRAME)
        };
        let next = until.into_iter().chain(next).min();
        wait(next.map_or(f64::INFINITY, |t| t.saturating_sub(now) as f64 / MS));
        self.woke = self.now();
    }
    fn read(&mut self, buf: &mut [u8]) -> usize {
        // SAFETY: `read` writes at most the buffer's length.
        match unsafe { read(buf.as_mut_ptr(), buf.len()) } {
            0 => self.point(buf),
            n => n.min(buf.len()),
        }
    }
    fn read_ahead(&mut self, buf: &mut [u8]) -> usize {
        self.read(buf)
    }
    /// Asked at each thread's turn: here a program that has not slept for a
    /// frame's time shows it.
    fn stopped(&mut self) -> bool {
        let now = self.now();
        if now >= self.drawn.max(self.woke) + FRAME {
            self.draw(now);
        }
        wanted() != 0
    }
    fn screen(&mut self) -> Option<&'static Screen> {
        Some(&SCREEN)
    }
    fn tiles<'a>(&mut self, page: &'a mut Page) -> Option<&'a TilePage> {
        let page: *mut Page = page;
        let (count, end) = &mut self.tiles;
        if *count == 0 {
            *end = page.wrapping_add(1).cast();
        }
        if page.wrapping_add(*count + 1).cast() != *end || !(page as usize).is_multiple_of(4) {
            return None;
        }
        *count += 1;
        // SAFETY: the page's own bytes, aligned for the words; the exclusive
        // borrow is given up for this one, and any bits are a word.
        Some(unsafe { &*page.cast::<TilePage>() })
    }
    fn untile(&mut self) {
        self.tiles = (0, core::ptr::null_mut());
    }
}

/// Memory for the file of program `n`, `len` bytes, which the caller fills
/// before `run`; null if there is no such program, or it has one.
#[unsafe(no_mangle)]
pub extern "C" fn program_room(n: usize, len: usize) -> *mut u8 {
    let file = vec![0u8; len].leak();
    let at = file.as_mut_ptr();
    // SAFETY: `file`'s own bytes, which it gives up; JavaScript writes them
    // while no Rust code runs, before `run` first reads them.
    let shared = unsafe { core::slice::from_raw_parts(at, len) };
    let kept = FILES.get(n).is_some_and(|f| f.set(shared).is_ok());
    if kept { at } else { core::ptr::null_mut() }
}

/// The pages a program has, and the pool's size in bytes, for the page's
/// words about it.
#[unsafe(no_mangle)]
pub extern "C" fn pages() -> usize {
    BOARD_PAGES
}

/// The demonstration, round after round, and what the visitor asks for.
#[unsafe(no_mangle)]
pub extern "C" fn run(still: bool, first: u32) -> ! {
    std::panic::set_hook(Box::new(|info| {
        let text = info.to_string();
        // SAFETY: `died` reads the text and is done with it.
        unsafe { died(text.as_ptr(), text.len()) };
    }));
    // SAFETY: the one reference to it: `run` never returns, and the Worker
    // calls it once.
    let pool = unsafe { &mut *POOL.0.get() };
    let mut cache = Box::new(CodeCache::new());
    let mut tab = Tab::new(still);
    let mut terminal = vt::Vt::new(&mut tab, &SCREEN);
    let mut machine = Machine {
        pool,
        cache: &mut cache,
        translator: None,
        ntdll: None,
        // Whoever took a program over may think as long as they like.
        patience: Some(u32::MAX),
        log: "below",
    };
    let (mut files, mut want) = (Drive::new(), first);
    let _ = show::first_files(&mut files);
    let mut before = None;
    let mut opened = false;
    loop {
        match (want as usize).checked_sub(2).and_then(|n| Some((n, program(n)?))) {
            Some((n, chosen)) => {
                running(want);
                terminal.write(CLEAN);
                terminal.write(b"\x1b[2J\x1b[H\x1b[?25h");
                let mut bar = Bar::new(&mut terminal, 520).log_apart();
                let status =
                    show::run(&mut machine, &mut bar, &mut files, &chosen, &RUNS[n], false);
                bar.settle();
                running(0);
                let failed = (status != 0 && status != STOPPED).then_some((NAMES[n], status));
                terminal.write(CLEAN);
                let mut bar = Bar::new(&mut terminal, 520).log_apart();
                bar.memory("", 0, BOARD_PAGES);
                let rows =
                    ["The program has ended.", "", "Choose another one, or the demonstration."];
                show::caption(&mut bar, &rows, failed.map(|f| (f, "below")), None);
            }
            None => {
                running(1);
                // Once, as the board when it is switched on.
                if !core::mem::replace(&mut opened, true) && !show::opening(&machine, &mut terminal)
                {
                    want = take_wanted();
                    continue;
                }
                files = Drive::new();
                let _ = show::first_files(&mut files);
                for scene in demo::SCENES {
                    let n = NAMES.iter().position(|&name| name == scene.program);
                    let Some(program) = n.and_then(program) else { continue };
                    if !show::scene(
                        &mut machine,
                        &mut terminal,
                        &mut files,
                        &program,
                        scene,
                        &mut before,
                    ) {
                        break;
                    }
                }
            }
        }
        want = take_wanted();
    }
}
