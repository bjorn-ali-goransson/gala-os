//! A program's run, and the demonstration's scenes: what every place that
//! runs programs one after another shares, the board (`board`) and the
//! browser (`wasm/micro`). They lend the memory and a `Platform`.

use crate::bar::Bar;
use crate::demo::{self, Run, Scene};
use crate::jit::{Code, Translator};
use crate::kernel::status::STOPPED;
use crate::kernel::{KERNEL32, Kernel, Log, Platform};
use crate::mem::{CodeCache, Page};
use crate::script::{Script, Step};
use crate::store::{Files, ROOT, Store};
use crate::{COLUMNS, ROWS, linux};
use core::fmt::{self, Write};

/// What programs may write in files, all of them, in bytes.
const ROOM: usize = 512;
/// The files that one program leaves to the next.
pub type Drive = Store<'static, ROOM>;

/// A program's file: Windows', or a static one of Linux'.
#[derive(Clone, Copy)]
pub struct Program<'a> {
    pub name: &'a str,
    pub file: &'a [u8],
}

/// What programs run with, lent for as long as they do.
pub struct Machine<'a> {
    pub pool: &'a mut [Page],
    pub cache: &'a mut CodeCache,
    /// None: the interpreter alone.
    pub translator: Option<Translator<'a>>,
    pub ntdll: Option<&'static [u8]>,
    /// The keys are a demonstration's: a person's first one ends the
    /// script, and so many milliseconds without any the program.
    pub patience: Option<u32>,
    /// Where a person finds the kernel's lines.
    pub log: &'static str,
}

impl Machine<'_> {
    fn parts(&mut self) -> (&mut [Page], Code<'_>) {
        let translator = self
            .translator
            .as_mut()
            .map(|t| Translator { jit: &mut *t.jit, processor: &mut *t.processor });
        (&mut *self.pool, Code { cache: Some(&mut *self.cache), translator })
    }
}

macro_rules! say {
    ($p:expr, $($arg:tt)*) => {
        // The console's writes do not fail.
        let _ = write!(Log($p), "micro: {}\r\n", format_args!($($arg)*));
    };
}

/// The files there are at first; Err: the one there was no room for.
pub fn first_files(files: &mut Drive) -> Result<(), &'static str> {
    demo::FILES.iter().try_for_each(|&(path, text)| files.add(path, text).map_err(|_| path))
}

/// Runs a program to its end with these arguments, and with the run's keys
/// if they are to be `typed`: its exit status.
pub fn run(
    machine: &mut Machine<'_>,
    board: &mut impl Platform,
    files: &mut Drive,
    program: &Program<'_>,
    run: &'static Run,
    typed: bool,
) -> u32 {
    let keys = if typed { run.keys } else { &[] };
    if program.file.starts_with(b"\x7fELF") {
        run_linux(machine, board, files, program, run.args, keys)
    } else {
        run_windows(machine, board, files, program, run.args, keys)
    }
}

// Either personality's tables are on the stack while it runs, and not the
// other's: hence functions of their own. Both have the script for a
// platform, keys or none: a second type would be a second copy of the
// interpreter, in flash and (micro/rp2350/hot.ld) in RAM.

#[inline(never)]
fn run_windows(
    machine: &mut Machine<'_>,
    board: &mut impl Platform,
    files: &mut Drive,
    program: &Program<'_>,
    args: &'static [&'static str],
    keys: &'static [Step<'static>],
) -> u32 {
    // Of the files it gets the one it is started with, as a copy: it may
    // well write it.
    let mut text = [0; ROOM];
    let name = args.first().copied();
    let node = name.and_then(|n| files.child(ROOT, n.as_bytes(), true));
    let len = node.map_or(0, |n| files.read(n, 0, &mut text));
    let disk = [(name.unwrap_or(""), &text[..len])];

    let (patience, ntdll) = (machine.patience, machine.ntdll);
    let mut typist = script(board, keys, patience);
    let (pool, code) = machine.parts();
    let mut kernel = Kernel::new(pool, &mut typist);
    kernel.code(code);
    if let Some(file) = ntdll {
        kernel.ntdll(file);
    }
    kernel.dll(KERNEL32).args(name.unwrap_or(""));
    if node.is_some() {
        kernel.files(&disk);
    }
    let status = kernel.run(program.name, program.file).status;
    let mut lost = false;
    kernel.written(|path, size, read| lost |= name == Some(path) && !keep(files, path, size, read));
    say_end(program.name, keys, &mut typist, patience);
    if lost {
        say!(&mut typist, "{}: no room to keep {}", program.name, name.unwrap_or(""));
        return 1;
    }
    status
}

#[inline(never)]
fn run_linux(
    machine: &mut Machine<'_>,
    board: &mut impl Platform,
    files: &mut Drive,
    program: &Program<'_>,
    args: &'static [&'static str],
    keys: &'static [Step<'static>],
) -> u32 {
    let patience = machine.patience;
    let mut typist = script(board, keys, patience).pace(demo::PACE);
    let (pool, code) = machine.parts();
    let name = args.first().unwrap_or(&program.name);
    let start = linux::Program { args, ..linux::Program::new(name, program.file) };
    let status = linux::run(pool, code, &mut typist, files, &start).status;
    say_end(name, keys, &mut typist, patience);
    status
}

/// What types: a person, too, in the demonstration.
fn script<'a, P: Platform>(
    board: &'a mut P,
    keys: &'static [Step<'static>],
    patience: Option<u32>,
) -> Script<'a, P> {
    let mut script = Script::new(board, keys);
    script.patience = patience.map(|ms| u64::from(ms) * 10_000);
    script
}

/// How long the program worked for each of the script's keys, and what the
/// script did not do itself.
fn say_end<P: Platform>(
    name: &str,
    keys: &[Step<'_>],
    script: &mut Script<'_, P>,
    patience: Option<u32>,
) {
    script.rest();
    if !keys.is_empty() {
        let keys = keys.iter().map(|k| k.1);
        for (n, keys) in core::iter::once(&b"(start)"[..]).chain(keys).enumerate() {
            let Some((ms, first)) = script.times().nth(n) else { break };
            say!(
                script,
                "{name}: worked {ms} ms, {first} of them before it waited again, for {}",
                keys.escape_ascii()
            );
        }
    }
    let (person, given_up) = script.end();
    if person {
        say!(script, "{name}: a person typed, and the script stopped");
    }
    if given_up {
        say!(script, "{name}: ended: no key for {} s", patience.unwrap_or(0) / 1000);
    }
}

/// A file a Windows program wrote, for the next programs.
fn keep(files: &mut Drive, path: &str, size: u32, read: &dyn Fn(u32, &mut [u8])) -> bool {
    let there = files.child(ROOT, path.as_bytes(), true);
    let Some(node) = there.or_else(|| files.create(ROOT, path.as_bytes(), false).ok()) else {
        return false;
    };
    let mut part = [0; 64];
    let mut done = files.resize(node, 0).is_ok();
    for at in (0..size).step_by(part.len()) {
        let n = part.len().min((size - at) as usize);
        read(at, &mut part[..n]);
        done = done && files.write(node, at.into(), &part[..n]).is_ok();
    }
    done
}

/// gala's fort, the kernel's own (`console::banner`), and what this is:
/// the first thing on the screen, before a demonstration. Each row is
/// centred: the fort's are of one length.
const FORT: &str = include_str!("../../kernel/assets/fort.txt");
const OPENING: [&str; 3] = ["", "gala micro", "Windows and Linux programs in 520 KB of RAM"];

/// The opening for its time. False: the platform ended it.
pub fn opening(machine: &Machine<'_>, terminal: &mut impl Platform) -> bool {
    terminal.write(CLEAN);
    let mut bar = Bar::new(terminal, 520).log_apart();
    bar.memory("", 0, machine.pool.len());
    let mut rows = [""; ROWS];
    let mut n = 0;
    for (row, text) in rows.iter_mut().zip(FORT.lines().chain(OPENING)) {
        *row = text;
        n += 1;
    }
    caption(&mut bar, &rows[..n], None, Some(demo::OPENING));
    !bar.stopped()
}

/// How the scene before ended, if not well: its program and status.
pub type Failure = Option<(&'static str, u32)>;

/// A scene: its caption for its time, then its program. `before` is said
/// with the caption, and gets this program's end if it was not well. False:
/// the platform ended it.
pub fn scene(
    machine: &mut Machine<'_>,
    terminal: &mut impl Platform,
    files: &mut Drive,
    program: &Program<'_>,
    scene: &'static Scene,
    before: &mut Failure,
) -> bool {
    terminal.write(CLEAN);
    let mut bar = Bar::new(terminal, 520).log_apart();
    // The bar shows the pool as nobody's meanwhile.
    bar.memory("", 0, machine.pool.len());
    let failed = before.take().map(|f| (f, machine.log));
    caption(&mut bar, scene.caption, failed, Some(demo::CAPTION));
    if bar.stopped() {
        return false;
    }
    let status = run(machine, &mut bar, files, program, &scene.run, true);
    bar.settle();
    if status != 0 && status != STOPPED {
        *before = Some((scene.program, status));
    }
    !bar.stopped()
}

/// Ends any sequence, then the modes that a program which was ended leaves
/// behind: the other screen, the mouse, bracketed paste, synchronized
/// output; the cursor's shape.
pub const CLEAN: &[u8] = b"\x1b[!p\x1b[?2026l\x1b[?1002;1006;2004;1036l\x1b[?1049l\x1b[0 q";

/// The text on an empty screen for its time in milliseconds, or until the
/// platform ends it. `failed`: how a program ended, and where the log is.
pub fn caption(
    screen: &mut impl Platform,
    rows: &[&str],
    failed: Option<((&str, u32), &str)>,
    time: Option<u32>,
) {
    screen.write(b"\x1b[2J\x1b[?25l");
    let mut out = Screen(screen);
    let top = ROWS.saturating_sub(rows.len()) / 2;
    for (n, text) in rows.iter().enumerate() {
        let column = COLUMNS.saturating_sub(text.chars().count()) / 2 + 1;
        let _ = write!(out, "\x1b[{};{column}H{text}", top + n + 1);
    }
    if let Some(((name, status), log)) = failed {
        let _ =
            write!(out, "\x1b[{ROWS};3H{name} ended with {status:#x}: why is in the log, {log}");
    }
    let end = time.map(|ms| screen.now() + u64::from(ms) * 10_000);
    // What the terminal says of itself, and keys meant for the last scene.
    let mut keys = [0; 16];
    while end.is_none_or(|end| screen.now() < end) && !screen.stopped() {
        while screen.read(&mut keys) > 0 {}
        screen.idle(end);
    }
    screen.write(b"\x1b[2J\x1b[H\x1b[?25h");
}

struct Screen<'p, P>(&'p mut P);

impl<P: Platform> Write for Screen<'_, P> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.write(s.as_bytes());
        Ok(())
    }
}
