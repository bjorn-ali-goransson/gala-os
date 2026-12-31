//! The script of a demonstration, and the person who may take it over.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use gala_micro::bar::Bar;
use gala_micro::kernel::Platform;
use gala_micro::kernel::status::STOPPED;
use gala_micro::kernel::{KERNEL32, Kernel};
use gala_micro::mem::PAGE;
use gala_micro::script::{Script, Step};
use std::collections::VecDeque;

const MS: u64 = 10_000;

/// A board whose time jumps to what it sleeps for, and what is typed when.
#[derive(Default)]
struct Board {
    now: u64,
    keys: VecDeque<(u64, &'static [u8])>,
    written: Vec<u8>,
    log: Vec<u8>,
    stop_at: Option<u64>,
}

impl Platform for Board {
    fn now(&mut self) -> u64 {
        self.now
    }
    fn write(&mut self, bytes: &[u8]) {
        self.written.extend_from_slice(bytes);
    }
    fn log(&mut self, bytes: &[u8]) {
        self.log.extend_from_slice(bytes);
    }
    fn idle(&mut self, until: Option<u64>) {
        let typed = self.keys.front().map(|k| k.0);
        let first = [until, typed, self.stop_at].into_iter().flatten().filter(|&t| t > self.now);
        self.now = first.min().expect("it would sleep for ever");
    }
    fn read(&mut self, buf: &mut [u8]) -> usize {
        match self.keys.front() {
            Some(&(at, keys)) if at <= self.now => {
                self.keys.pop_front();
                buf[..keys.len()].copy_from_slice(keys);
                keys.len()
            }
            _ => 0,
        }
    }
    fn stopped(&mut self) -> bool {
        self.stop_at.is_some_and(|at| at <= self.now)
    }
}

/// What a program that only reads gets, and when it is ended.
fn typed(keys: &[(u64, &'static [u8])], steps: &[Step]) -> (Vec<u8>, u64, (bool, bool)) {
    let mut board = Board { keys: keys.iter().copied().collect(), ..Board::default() };
    let mut script = Script::new(&mut board, steps).hands_over(30_000);
    let mut got = Vec::new();
    let mut buf = [0; 64];
    while !script.stopped() {
        let n = script.read(&mut buf);
        got.extend_from_slice(&buf[..n]);
        if n == 0 {
            script.awaited();
            script.idle(None);
        }
    }
    let end = script.end();
    (got, board.now / MS, end)
}

const STEPS: &[Step] = &[(1000, b"ab"), (1000, b"c")];

#[test]
fn alone_it_types_and_the_program_ends_after_a_while() {
    assert_eq!(typed(&[], STEPS), (b"abc".to_vec(), 32_000, (false, true)));
}

#[test]
fn a_person_takes_over() {
    // At 1.5 s: the last step is never typed, and 30 s count from their key.
    let (got, end, how) = typed(&[(1500 * MS, b"x"), (9000 * MS, b"\x1b[A")], STEPS);
    assert_eq!((got, end, how), (b"abx\x1b[A".to_vec(), 39_000, (true, true)));
    for key in [&b"\x1b"[..], b"\x1bOP", b"\x1bf", b"\x1b[15~", b"\x03", b"\x1b[<0;10;10M"] {
        assert!(typed(&[(1500 * MS, key)], STEPS).2.0, "{}", key.escape_ascii());
    }
}

/// What a terminal says by itself reaches the program and changes nothing.
#[test]
fn a_terminal_is_no_person() {
    for answer in [
        &b"\x1b[?62;22c"[..],
        b"\x1b[5;7R",
        b"\x1b[<35;10;10M",
        b"\x1b[<0;10;10m",
        b"\x1b[I",
        b"\x1b]11;rgb:0000/0000/0000\x1b\\",
        b"\x1b]4;1;rgb:c/0/0\x07",
        b"\x1b[0n\x1b[1;1R",
    ] {
        let (got, end, how) = typed(&[(1500 * MS, answer)], STEPS);
        assert_eq!((end, how), (32_000, (false, true)), "{}", answer.escape_ascii());
        assert_eq!(got, [b"ab", answer, b"c"].concat());
    }
}

/// The board can end a program that would not end by itself, and the
/// kernel's lines are not on its screen.
#[test]
fn the_board_ends_a_program() {
    let exe = concat!(env!("CARGO_MANIFEST_DIR"), "/../user/bin/wait_test.exe");
    let exe = std::fs::read(exe).unwrap();
    for at in [0, 1] {
        let mut board = Board { stop_at: Some(at), ..Board::default() };
        let mut pool = vec![[0u8; PAGE]; 60];
        let mut bar = Bar::new(&mut board, 520).log_apart();
        let mut script = Script::new(&mut bar, &[]);
        let mut kernel = Kernel::new(&mut pool, &mut script);
        kernel.dll(KERNEL32);
        assert_eq!(kernel.run("wait_test.exe", &exe).status, STOPPED);
        let (written, log) = (&board.written, String::from_utf8_lossy(&board.log));
        assert!(log.starts_with("micro: wait_test.exe: exit 0xe0000003; "), "{log}");
        assert!(!written.windows(6).any(|w| w == b"micro:"));
    }
}
