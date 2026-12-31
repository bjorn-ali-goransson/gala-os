//! Keys typed by the clock: a demonstration as data.
//!
//! `Script` is the board with a pair of hands, a `Platform` around the
//! real one, so every program's keys come from it alike. A step is typed
//! its delay after the program starts to wait for input, never while the
//! program still works: however slow the board is, each step's result
//! shows before the next one comes. When the steps are over, or before,
//! the real keyboard types too.
//!
//! With `hands_over`, a person's first key ends the script: the program is
//! theirs from then on. Once nobody, script or person, has typed for a
//! while, or the program takes that long over one key, the program ends:
//! a demonstration goes on whatever was done to it. What a terminal sends
//! by itself (its answers, the mouse passing over it) is no person's key; a
//! button pressed is.
//!
//! It also has the part of a terminal nobody is at: a program that asks
//! what the terminal is (DA1) gets a VT100's answer, unless a real one
//! gives its own.

use crate::gfx::TilePage;
use crate::kernel::Platform;
use crate::mem::Page;
use crate::vt::Screen;

/// Primary device attributes (DA1): the question, and a VT100's answer.
const QUESTION: &[u8] = b"\x1b[c";
const ANSWER: &[u8] = b"\x1b[?1;0c";
/// How long a real terminal has to answer (100 ns).
const PATIENCE: u64 = 300 * 10_000;
/// A program that worked longer than this since it last waited has shown
/// something new (100 ns).
const WORKED: u64 = 50 * 10_000;
/// The steps whose times are kept.
const TIMES: usize = 24;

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
    /// How many bytes of `QUESTION` were written last; all: asked.
    asked: usize,
    answer: Option<u64>,
    /// What the program worked for each step, the first its start, in
    /// microseconds.
    times: [u32; TIMES],
    /// The part of it until the program first waited again, in milliseconds
    /// and one more (0: it has not): what a person waits for. The rest is
    /// timers and the like, until the next step.
    firsts: [u16; TIMES],
    step: usize,
    /// When it last began to work.
    since: u64,
    /// `hands_over`'s while, in 100 ns, and when a key last came.
    pub(crate) patience: Option<u64>,
    last: u64,
    given_up: bool,
    /// A person has typed.
    person: bool,
    seen: Seen,
}

/// Where the terminal's input stands, for `Script::by_person`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Seen {
    Ground,
    Escape,
    Csi,
    /// `ESC [ <`, a report of the mouse's: its first number, until `;`.
    Mouse(u8, bool),
    /// `ESC ]` or `ESC P`: an answer, to BEL or `ESC \`.
    Answer,
}

impl<'a, P: Platform> Script<'a, P> {
    pub fn new(platform: &'a mut P, steps: &'a [Step<'a>]) -> Self {
        let since = platform.now();
        Script {
            platform,
            steps,
            typed: 0,
            pace: 0,
            due: None,
            asked: 0,
            answer: None,
            times: [0; TIMES],
            firsts: [0; TIMES],
            step: 0,
            since,
            patience: None,
            last: since,
            given_up: false,
            person: false,
            seen: Seen::Ground,
        }
    }

    /// A person's key ends the script, and `ms` without any key the program.
    pub fn hands_over(mut self, ms: u32) -> Self {
        self.patience = Some(u64::from(ms) * 10_000);
        self
    }

    /// Whether a person typed, and whether the program was ended because
    /// no key came for too long.
    pub fn end(&self) -> (bool, bool) {
        (self.person, self.given_up)
    }

    /// Follows the terminal's input: whether a person's key is in it.
    fn by_person(&mut self, bytes: &[u8]) -> bool {
        let mut person = false;
        for &b in bytes {
            self.seen = match (self.seen, b) {
                (Seen::Answer, 7) => Seen::Ground,
                (Seen::Answer, b) if b != 0x1b => Seen::Answer,
                (_, 0x1b) => Seen::Escape,
                (Seen::Escape, b'[') => Seen::Csi,
                (Seen::Escape, b']' | b'P') => Seen::Answer,
                (Seen::Escape, b'\\') => Seen::Ground,
                (Seen::Csi, b'<') => Seen::Mouse(0, true),
                (Seen::Mouse(n, true), b'0'..=b'9') => {
                    Seen::Mouse(n.saturating_mul(10).saturating_add(b - b'0'), true)
                }
                (Seen::Mouse(n, _), end) if !(0x40..=0x7e).contains(&end) => Seen::Mouse(n, false),
                (Seen::Mouse(button, _), end) => {
                    // A button pressed; not one let go, nor a movement.
                    person |= end == b'M' && button < 32;
                    Seen::Ground
                }
                (Seen::Csi, b) if !(0x40..=0x7e).contains(&b) => Seen::Csi,
                (Seen::Csi, end) => {
                    // Reports: attributes, the cursor's place, the status,
                    // modes, the focus, sizes.
                    person |= !matches!(end, b'c' | b'R' | b'n' | b'y' | b'I' | b'O' | b't');
                    Seen::Ground
                }
                (Seen::Ground | Seen::Escape | Seen::Answer, _) => {
                    person = true;
                    Seen::Ground
                }
            };
        }
        // The Escape key alone.
        if self.seen == Seen::Escape && bytes == b"\x1b" {
            self.seen = Seen::Ground;
            person = true;
        }
        person
    }

    /// The terminal sent these.
    fn came(&mut self, bytes: &[u8]) {
        if self.asked == QUESTION.len() && bytes.contains(&0x1b) {
            (self.asked, self.answer) = (0, None);
        }
        if self.patience.is_some() && self.by_person(bytes) {
            (self.person, self.last) = (true, self.platform.now());
            (self.steps, self.typed, self.due) = (&[], 0, None);
        }
    }

    /// A step's keys come one by one, `ms` apart, as if typed. One that
    /// starts with ESC (an arrow key, say) stays whole, or a program would
    /// take it for the Escape key: programs tell the two apart by time, so
    /// what follows a lone ESC should also wait 100 ms or more.
    pub fn pace(mut self, ms: u32) -> Self {
        self.pace = ms;
        self
    }

    /// How long the program worked, in milliseconds: from its start until
    /// it waited for the first step, then for each step's keys. What it
    /// waited itself does not count.
    /// The second number: until it first waited at all.
    pub fn times(&self) -> impl Iterator<Item = (u64, u16)> + '_ {
        let firsts = self.firsts.iter().map(|f| f.saturating_sub(1));
        let times = self.times.iter().map(|&t| u64::from(t) / 1000);
        times.zip(firsts).take(self.step + 1)
    }

    /// The program stops to work, or ends: how long it did.
    pub fn rest(&mut self) -> u64 {
        let now = self.platform.now();
        let worked = now.saturating_sub(self.since);
        if let Some(time) = self.times.get_mut(self.step) {
            *time = time.saturating_add(u32::try_from(worked / 10).unwrap_or(u32::MAX));
            if let Some(first) = self.firsts.get_mut(self.step).filter(|f| **f == 0) {
                *first = u16::try_from(*time / 1000 + 1).unwrap_or(u16::MAX);
            }
        }
        self.since = now;
        worked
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
        for &b in bytes {
            self.asked = match QUESTION.get(self.asked) {
                None => self.asked,
                Some(&q) if q == b => self.asked + 1,
                _ => usize::from(b == QUESTION[0]),
            };
        }
        self.platform.write(bytes);
    }

    fn idle(&mut self, until: Option<u64>) {
        self.rest();
        let end = self.patience.map(|p| self.last.saturating_add(p));
        let first = [until, self.due, self.answer, end].into_iter().flatten().min();
        self.platform.idle(first);
        self.since = self.platform.now();
    }

    fn read(&mut self, buf: &mut [u8]) -> usize {
        let n = self.platform.read(buf);
        if n > 0 {
            self.came(&buf[..n.min(buf.len())]);
            return n;
        }
        let now = self.platform.now();
        if self.answer.is_some_and(|a| a <= now) && buf.len() >= ANSWER.len() {
            (self.asked, self.answer) = (0, None);
            buf[..ANSWER.len()].copy_from_slice(ANSWER);
            return ANSWER.len();
        }
        if self.due.is_none_or(|d| d > now) {
            return 0;
        }
        let Some((&(_, keys), rest)) = self.steps.split_first() else { return 0 };
        if self.typed == 0 {
            self.step += 1;
            self.since = now;
        }
        let left = keys.get(self.typed..).unwrap_or(&[]);
        let at_once = self.pace == 0 || keys.first() == Some(&0x1b);
        let n = if at_once { left.len() } else { left.len().min(1) }.min(buf.len());
        buf[..n].copy_from_slice(&left[..n]);
        self.typed += n;
        self.last = now;
        if n == left.len() {
            (self.steps, self.typed, self.due) = (rest, 0, None);
        } else if !at_once {
            self.due = None;
        }
        n
    }

    fn read_ahead(&mut self, buf: &mut [u8]) -> usize {
        let n = self.platform.read_ahead(buf);
        self.came(&buf[..n.min(buf.len())]);
        n
    }

    fn awaited(&mut self) {
        let worked = self.rest();
        self.platform.awaited();
        let after = |ms: u32| self.since.saturating_add(u64::from(ms) * 10_000);
        if self.asked == QUESTION.len() {
            self.answer = self.answer.or(Some(self.since + PATIENCE));
        } else if let Some(&(delay, _)) = self.steps.first()
            && (self.due.is_none() || worked > WORKED)
        {
            self.due = Some(after(if self.typed == 0 { delay } else { self.pace }));
        }
    }

    fn log(&mut self, bytes: &[u8]) {
        self.platform.log(bytes);
    }

    fn answers(&mut self) -> bool {
        self.platform.answers()
    }

    fn screen(&mut self) -> Option<&'static Screen> {
        self.platform.screen()
    }

    fn tiles<'a>(&mut self, page: &'a mut Page) -> Option<&'a TilePage> {
        self.platform.tiles(page)
    }

    fn untile(&mut self) {
        self.platform.untile();
    }

    fn status(&mut self, text: &str) -> bool {
        self.platform.status(text)
    }

    fn stopped(&mut self) -> bool {
        if self.platform.stopped() {
            return true;
        }
        if let Some(patience) = self.patience {
            self.given_up = self.platform.now() >= self.last.saturating_add(patience);
        }
        self.given_up
    }

    fn memory(&mut self, name: &str, used: usize, total: usize) {
        self.platform.memory(name, used, total);
    }
}
