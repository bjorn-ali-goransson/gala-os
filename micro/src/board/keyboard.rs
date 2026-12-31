//! The Bluetooth keyboard on the board: the radio (`chip::cyw43`) and the
//! protocol (`gala_micro::ble`) as one more source of what is typed.
//!
//! It works while the program waits, at `idle`: that never holds a program
//! up, and what comes meanwhile stays in the radio's ring, which has room
//! for some 140 reports. At most one `poll` comes between two looks for
//! input, for the protocol keeps no more than 16 keys.
//!
//! Its bond lives as long as the board has power: writing it to the flash
//! that the kernel runs from is a step of its own (ROADMAP MI).

use super::chip::{self, cyw43::Radio};
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering::Relaxed};
use gala_micro::ble::{Ble, keys, say};

/// How long a line for the person stays on the status bar (100 ns). Digits
/// to type stay until something else is said.
const SHOWN: u64 = 10_000 * 10_000;

pub struct Keyboard {
    radio: Radio,
    ble: Ble,
    /// When `ble` wants to be asked again.
    next: u64,
    /// Typed, and not read yet.
    typed: [u8; 32],
    waiting: usize,
    /// `Ble::caption`'s count, and the board's own, one for each change of
    /// what is to be shown (0: nothing was).
    said: u32,
    notice: u32,
    /// When it is taken away (None: it is not there, or stays).
    until: Option<u64>,
    shown: bool,
    /// The radio's failures the log has.
    failures: u32,
}

/// Not on the stack, which has no room for it.
struct Place(UnsafeCell<Option<Keyboard>>);

// SAFETY: `start` hands out the only reference there ever is.
unsafe impl Sync for Place {}

static PLACE: Place = Place(UnsafeCell::new(None));
static TAKEN: AtomicBool = AtomicBool::new(false);

/// Starts the radio. None: it is not there, or fails (the log has why), and
/// the board goes on without a keyboard.
#[inline(never)]
pub fn start() -> Option<&'static mut Keyboard> {
    if TAKEN.swap(true, Relaxed) {
        return None;
    }
    let radio = chip::cyw43::start()?;
    // SAFETY: `TAKEN` lets one caller come here, once.
    let place = unsafe { &mut *PLACE.0.get() };
    Some(place.insert(Keyboard {
        radio,
        ble: Ble::new(&keys::US),
        next: 0,
        typed: [0; 32],
        waiting: 0,
        said: 0,
        notice: 0,
        until: None,
        shown: false,
        failures: 0,
    }))
}

impl Keyboard {
    /// Does what is due. False: there is something to read or to show, and
    /// it is no time to sleep.
    #[inline(never)]
    pub fn work(&mut self) -> bool {
        if self.waiting > 0 {
            return false;
        }
        let now = chip::now();
        self.next = self.ble.poll(now, &mut self.radio);
        while let Some(event) = self.ble.event() {
            log!("{event}");
            if let say::Event::Failed(..) = event {
                self.say_counts();
            }
        }
        let counts = &self.radio.counts;
        let failures = counts.dropped.wrapping_add(counts.torn);
        if failures != self.failures {
            self.failures = failures;
            self.say_counts();
        }
        // The board has nowhere to keep it, but it is not forgotten here.
        if let Some(Some(bond)) = self.ble.bond() {
            log!("ble: {bond:?} is kept until the power goes");
        }
        self.waiting = self.ble.read(now, &mut self.typed);
        let before = self.notice;
        self.look(now);
        self.waiting == 0 && self.notice == before
    }

    /// What the radio did, for the log.
    #[inline(never)]
    fn say_counts(&self) {
        log!("radio: {}", self.radio.counts);
    }

    /// Whether something else is to be shown now.
    fn look(&mut self, now: u64) {
        let (caption, said) = self.ble.caption();
        if said != self.said {
            self.said = said;
            self.shown = true;
            self.until = (!matches!(caption.show, say::Show::Type(_))).then_some(now + SHOWN);
            self.notice = self.notice.wrapping_add(1);
        } else if self.until.is_some_and(|u| now >= u) {
            (self.shown, self.until) = (false, None);
            self.notice = self.notice.wrapping_add(1);
        }
    }

    /// When it has to work again though the radio is silent.
    pub fn next(&self) -> u64 {
        self.until.map_or(self.next, |u| u.min(self.next))
    }

    pub fn read(&mut self, buf: &mut [u8]) -> usize {
        let n = self.waiting.min(buf.len());
        buf[..n].copy_from_slice(&self.typed[..n]);
        self.typed.copy_within(n..self.waiting, 0);
        self.waiting -= n;
        n
    }

    /// As `Platform::notice`. A status bar that has just begun (`seen` is
    /// 0) shows how things stand, and the log gets what the radio did.
    pub fn notice(&mut self, seen: &mut u32, text: &mut [u8]) -> Option<usize> {
        if *seen == 0 && self.said != 0 {
            self.said = self.said.wrapping_sub(1);
            self.look(chip::now());
            self.say_counts();
        }
        if core::mem::replace(seen, self.notice) == self.notice {
            return None;
        }
        let mut out = Text { text, len: 0 };
        if self.shown {
            // Cut where the row ends.
            let _ = write!(out, "{}", self.ble.caption().0);
        }
        Some(out.len)
    }
}

struct Text<'a> {
    text: &'a mut [u8],
    len: usize,
}

impl Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes() {
            *self.text.get_mut(self.len).ok_or(core::fmt::Error)? = b;
            self.len += 1;
        }
        Ok(())
    }
}
