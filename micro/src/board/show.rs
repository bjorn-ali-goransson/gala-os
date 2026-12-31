//! The demonstration for people: `demo::SCENES` round after round, with
//! fresh files each time, on the screen; the kernel's own lines go to the
//! log. It starts again when a terminal opens the USB port.

use super::{Board, Drive, Memory, PROGRAMS, RUNNING, chip, run_linux, run_windows, stack_use};
use core::fmt::{self, Write};
use core::sync::atomic::Ordering::Relaxed;
use gala_micro::bar::Bar;
use gala_micro::kernel::Platform;
use gala_micro::kernel::status::STOPPED;
use gala_micro::{COLUMNS, ROWS, demo};

/// How the scene before ended, if not well: its program and status.
type Failure = Option<(&'static str, u32)>;

pub fn run((pool, cache, jit): Memory<'_>) -> ! {
    let mut round = 0u32;
    let mut terminal = Board::new(true);
    #[cfg(feature = "dvi")]
    let mut terminal = gala_micro::vt::Vt::new(&mut terminal, &chip::screen::TEXT);
    let mut before: Failure = None;
    loop {
        round = round.wrapping_add(1);
        log!("demo: round {round}");
        #[cfg(feature = "dvi")]
        let (began, [before_it, ..]) = (chip::now(), chip::screen::state());
        if chip::opened() {
            log!("demo: a terminal has opened the USB port");
            chip::forget_opened();
        }
        let mut files = Drive::new();
        for (path, contents) in demo::FILES {
            if files.add(path, contents).is_err() {
                log!("demo: no room for the file {path}");
            }
        }
        let whole = demo::SCENES.iter().all(|scene| {
            let Some(n) = PROGRAMS.iter().position(|p| p.name == scene.program) else {
                log!("demo: {} is not in flash", scene.program);
                return true;
            };
            let program = &PROGRAMS[n];
            terminal.write(CLEAN);
            let mut bar = Bar::new(&mut terminal, 520).log_apart();
            // The bar shows the pool as nobody's meanwhile.
            bar.memory("", 0, pool.len());
            caption(&mut bar, scene.caption, before.take());
            if bar.stopped() {
                return false;
            }
            RUNNING.store(n as u32 + 1, Relaxed);
            let memory: Memory<'_> = (&mut *pool, &mut *cache, &mut *jit);
            let status = if program.file.starts_with(b"\x7fELF") {
                run_linux(memory, &mut bar, &mut files, program, &scene.run, true)
            } else {
                run_windows(memory, &mut bar, &mut files, program, &scene.run, true)
            };
            RUNNING.store(0, Relaxed);
            bar.settle();
            let (used, size) = stack_use();
            log!("{}: stack: {used} of {size} bytes used at most so far", program.name);
            if status != 0 && status != STOPPED {
                before = Some((program.name, status));
            }
            !bar.stopped()
        });
        #[cfg(feature = "dvi")]
        {
            let [frames, late, broken, fault] = chip::screen::state();
            let ms = (chip::now() - began) / 10_000;
            log!(
                "screen: {} frames in {ms} ms, {late} lines late, begun again {broken} times",
                frames.wrapping_sub(before_it)
            );
            #[cfg(feature = "graphics")]
            log!(
                "screen: the longest line took {} of its 4571 cycles to draw",
                chip::screen::longest()
            );
            if fault != 0 {
                log!("screen: STOPPED: the second processor has had exception {fault}");
            }
        }
        if whole {
            log!("demo: the round is over");
        }
    }
}

/// Ends any sequence, then the modes that a program which was ended leaves
/// behind: the other screen, the mouse, bracketed paste, synchronized
/// output; the cursor's shape.
const CLEAN: &[u8] = b"\x1b[!p\x1b[?2026l\x1b[?1002;1006;2004;1036l\x1b[?1049l\x1b[0 q";

/// The text on an empty screen for its time.
fn caption(screen: &mut impl Platform, rows: &[&str], before: Failure) {
    screen.write(b"\x1b[2J\x1b[?25l");
    let mut out = Screen(screen);
    let top = ROWS.saturating_sub(rows.len()) / 2;
    for (n, text) in rows.iter().enumerate() {
        let column = COLUMNS.saturating_sub(text.chars().count()) / 2 + 1;
        let _ = write!(out, "\x1b[{};{column}H{text}", top + n + 1);
    }
    if let Some((name, status)) = before {
        let _ = write!(
            out,
            "\x1b[{ROWS};3H{name} ended with {status:#x}: why is in the log, on UART0 (GP0)"
        );
    }
    let end = screen.now() + u64::from(demo::CAPTION) * 10_000;
    // What the terminal says of itself, and keys meant for the last scene.
    let mut keys = [0; 16];
    while screen.now() < end && !screen.stopped() {
        while screen.read(&mut keys) > 0 {}
        screen.idle(Some(end));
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
