//! Keys typed by the clock: a demonstration as data.
//!
//! `Script` is the board with a pair of hands, a `Platform` around the
//! real one, so every program's keys come from it alike. A step is typed
//! its delay after the program starts to wait for input, never while the
//! program still works: however slow the board is, each step's result
//! shows before the next one comes. When the steps are over, or before,
//! the real keyboard types too.

use crate::kernel::Platform;

/// Milliseconds after the program waits for input, and what is typed then.
pub type Step<'a> = (u32, &'a [u8]);

pub struct Script<'a, P> {
    platform: &'a mut P,
    steps: &'a [Step<'a>],
    /// Bytes of the first step already typed.
    typed: usize,
    /// Between the keys of a step, in milliseconds.
    pace: u32,
    due: Option<u64>,
}

impl<'a, P: Platform> Script<'a, P> {
    pub fn new(platform: &'a mut P, steps: &'a [Step<'a>]) -> Self {
        Script { platform, steps, typed: 0, pace: 0, due: None }
    }

    /// A step's keys come one by one, `ms` apart, as if typed. One that
    /// starts with ESC (an arrow key, say) stays whole, or a program would
    /// take it for the Escape key: programs tell the two apart by time, so
    /// what follows a lone ESC should also wait 100 ms or more.
    pub fn pace(mut self, ms: u32) -> Self {
        self.pace = ms;
        self
    }

    /// Every step was typed.
    pub fn is_over(&self) -> bool {
        self.steps.is_empty()
    }
}

impl<P: Platform> Platform for Script<'_, P> {
    fn now(&mut self) -> u64 {
        self.platform.now()
    }

    fn write(&mut self, bytes: &[u8]) {
        self.platform.write(bytes);
    }

    fn idle(&mut self, until: Option<u64>) {
        let first = self.due.map_or(until, |d| Some(until.map_or(d, |u| u.min(d))));
        self.platform.idle(first);
    }

    fn read(&mut self, buf: &mut [u8]) -> usize {
        let n = self.platform.read(buf);
        if n > 0 || self.due.is_none_or(|d| d > self.platform.now()) {
            return n;
        }
        let Some((&(_, keys), rest)) = self.steps.split_first() else { return 0 };
        let left = keys.get(self.typed..).unwrap_or(&[]);
        let at_once = self.pace == 0 || keys.first() == Some(&0x1b);
        let n = if at_once { left.len() } else { left.len().min(1) }.min(buf.len());
        buf[..n].copy_from_slice(&left[..n]);
        self.typed += n;
        if n == left.len() {
            (self.steps, self.typed, self.due) = (rest, 0, None);
        } else if !at_once {
            self.due = None;
        }
        n
    }

    fn awaited(&mut self) -> bool {
        let keyboard = self.platform.awaited();
        if let (None, Some(&(delay, _))) = (self.due, self.steps.first()) {
            let ms = if self.typed == 0 { delay } else { self.pace };
            self.due = Some(self.platform.now().saturating_add(u64::from(ms) * 10_000));
        }
        keyboard || !self.steps.is_empty()
    }

    fn memory(&mut self, name: &str, used: usize, total: usize) {
        self.platform.memory(name, used, total);
    }
}
