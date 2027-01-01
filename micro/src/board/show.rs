//! The demonstration for people: `demo::SCENES` round after round, with
//! fresh files each time, on the screen; the kernel's own lines go to the
//! log. It starts again when a terminal opens the USB port.

use super::{Board, PROGRAMS, RUNNING, chip, stack_use};
use core::fmt::Write;
use core::sync::atomic::Ordering::Relaxed;
use gala_micro::demo;
use gala_micro::show::{Drive, Failure, Machine, first_files, opening, scene};

pub fn run(mut machine: Machine<'_>) -> ! {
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
        let opened = chip::opened();
        if opened {
            log!("demo: a terminal has opened the USB port");
            chip::forget_opened();
        }
        // For whoever has just switched it on, or has just come.
        if (round == 1 || opened) && !opening(&machine, &mut terminal) {
            continue;
        }
        let mut files = Drive::new();
        if let Err(path) = first_files(&mut files) {
            log!("demo: no room for the file {path}");
        }
        let whole = demo::SCENES.iter().all(|part| {
            let Some(n) = PROGRAMS.iter().position(|p| p.name == part.program) else {
                log!("demo: {} is not in flash", part.program);
                return true;
            };
            let program = &PROGRAMS[n];
            RUNNING.store(n as u32 + 1, Relaxed);
            let whole = scene(&mut machine, &mut terminal, &mut files, program, part, &mut before);
            RUNNING.store(0, Relaxed);
            let (used, size) = stack_use();
            log!("{}: stack: {used} of {size} bytes used at most so far", program.name);
            whole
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
