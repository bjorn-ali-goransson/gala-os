//! The console's line discipline on the web platform: the kernel's log
//! and the programs' output share one stream (Node: standard error), as
//! they share the serial port on the metal kernel, so the same rule keeps
//! them apart (console.rs "The serial line discipline"): while a
//! program's output line is open, kernel lines are held and go out when
//! the program ends its line, exits ([`end_program`]), or has held them
//! past [`HOLD_NS`] (at the next kernel line), or when the held text
//! passes [`HELD_BYTES`]. (gala-um needs none: its program output has a
//! stream of its own.)

use alloc::string::String;
use std::sync::Mutex;

use super::{js, threads};

/// How long an open program line holds kernel lines back.
const HOLD_NS: u64 = 100_000_000;
/// The most held text before the program's line is broken after all.
const HELD_BYTES: usize = 4096;

struct Line {
    /// When the open program line began (`threads::raw_ns`; 0: none).
    open_since: u64,
    /// The process whose output opened it.
    owner: u64,
    /// Kernel lines waiting for it to end.
    held: String,
}

static LINE: Mutex<Line> = Mutex::new(Line { open_since: 0, owner: 0, held: String::new() });

fn line() -> std::sync::MutexGuard<'static, Line> {
    LINE.lock().unwrap_or_else(|e| e.into_inner())
}

impl Line {
    /// Ends the program's line (a newline if it is still open) and writes
    /// the held kernel lines.
    fn release(&mut self) {
        if core::mem::take(&mut self.open_since) != 0 {
            js::out(b"\n");
        }
        if !self.held.is_empty() {
            js::log(&self.held);
            self.held.clear();
        }
    }
}

/// A kernel line (or part of one).
pub fn log(text: &str) {
    let mut l = line();
    if l.open_since != 0
        && (threads::raw_ns().saturating_sub(l.open_since) > HOLD_NS
            || l.held.len() + text.len() > HELD_BYTES)
    {
        l.release();
    }
    if l.open_since != 0 {
        l.held.push_str(text);
    } else {
        js::log(text);
    }
}

/// Process `pid`'s output.
pub fn out(pid: u64, bytes: &[u8]) {
    let mut l = line();
    js::out(bytes);
    match bytes.last() {
        Some(b'\n') => {
            l.open_since = 0;
            l.release();
        }
        Some(_) if l.open_since == 0 || bytes.contains(&b'\n') => {
            l.open_since = threads::raw_ns().max(1);
            l.owner = pid;
        }
        _ => {}
    }
}

/// Process `pid` is gone: the line it left open ends and held kernel
/// lines go out. Another program's open line stays.
pub fn end_program(pid: u64) {
    let mut l = line();
    if crate::console::exit_ends_line(l.open_since != 0, l.owner, pid) {
        l.release();
    }
}
