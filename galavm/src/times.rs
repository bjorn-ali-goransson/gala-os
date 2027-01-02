//! How long things took, for galavm's log: the middle one, the one 95 of
//! 100 are under, and the worst, of any number of them in a fixed room.
//! [`Answers`] follows what a person waits for: from their input to the
//! picture that answers it.

use std::fmt;
use std::time::{Duration, Instant};

/// Steps a doubling of the time has: a reading is at most an eighth off.
const STEPS: u32 = 8;
const PLACES: usize = (STEPS * 30) as usize;

pub struct Times {
    places: [u32; PLACES],
    count: u32,
    worst: Duration,
}

impl Default for Times {
    fn default() -> Times {
        Times { places: [0; PLACES], count: 0, worst: Duration::ZERO }
    }
}

/// Where `us` microseconds are counted, and the most that place holds.
fn place(us: u32) -> usize {
    if us < STEPS {
        return us as usize;
    }
    let doublings = us.ilog2() - STEPS.ilog2();
    ((doublings * STEPS + (us >> doublings)) as usize).min(PLACES - 1)
}

fn most(place: usize) -> u32 {
    let place = place as u32;
    if place < 2 * STEPS {
        return place;
    }
    let doublings = place / STEPS - 1;
    ((place % STEPS + STEPS + 1) << doublings) - 1
}

impl Times {
    pub fn add(&mut self, took: Duration) {
        let us = u32::try_from(took.as_micros()).unwrap_or(u32::MAX);
        self.places[place(us)] += 1;
        self.count += 1;
        self.worst = self.worst.max(took);
    }

    pub fn count(&self) -> u32 {
        self.count
    }

    /// What `percent` of them took at most.
    pub fn at(&self, percent: u32) -> Duration {
        let mut left = (u64::from(self.count) * u64::from(percent)).div_ceil(100).max(1);
        for (n, c) in self.places.iter().enumerate() {
            if left <= u64::from(*c) {
                return Duration::from_micros(most(n).into()).min(self.worst);
            }
            left -= u64::from(*c);
        }
        self.worst
    }
}

/// `1.2/3.4/9.9 ms`: the middle, 95 of 100, the worst.
impl fmt::Display for Times {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.count == 0 {
            return f.write_str("none");
        }
        let ms = |d: Duration| d.as_secs_f64() * 1000.0;
        write!(f, "{:.1}/{:.1}/{:.1} ms", ms(self.at(50)), ms(self.at(95)), ms(self.worst))
    }
}

/// An input nothing on the screen changed for by then has no answer: a
/// key let go, a pointer over an empty place.
const PATIENCE: Duration = Duration::from_millis(100);

/// A person's input and the pictures that answer it. Of inputs that come
/// before a picture the first is timed: it waited longest.
#[derive(Default)]
pub struct Answers {
    asked: Option<Instant>,
    last: Option<Instant>,
    /// Between the pointer's moves, while it moves.
    pub moves: Times,
    /// From an input until the change it made was noticed.
    pub noticed: Times,
    /// And until the picture of it had left.
    pub left: Times,
}

impl Answers {
    pub fn asked(&mut self, now: Instant) {
        self.asked.get_or_insert(now);
    }

    /// An input that moves the pointer.
    pub fn moved(&mut self, now: Instant) {
        if let Some(gap) = self.last.replace(now).map(|l| now - l).filter(|g| *g < PATIENCE * 3) {
            self.moves.add(gap);
        }
        self.asked(now);
    }

    /// The screen was looked at, and `changed` or not: the input a change
    /// answers, for `left`.
    pub fn looked(&mut self, now: Instant, changed: bool) -> Option<Instant> {
        let waited = now.saturating_duration_since(self.asked?);
        if !changed && waited < PATIENCE {
            return None;
        }
        let asked = self.asked.take().filter(|_| changed && waited < PATIENCE)?;
        self.noticed.add(waited);
        Some(asked)
    }
}

/// What a log says of them.
impl fmt::Display for Answers {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{} moves of the pointer, one every {}; {} inputs answered: the change noticed after {}, its picture gone after {}",
            self.moves.count(),
            self.moves,
            self.noticed.count(),
            self.noticed,
            self.left
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reading_is_an_eighth_off_at_most() {
        for us in (0..3000).chain([65_535, 65_536, 1_000_000, 90_000_000]) {
            let top = most(place(us));
            assert!(top >= us && top - us <= us / STEPS, "{us}: {top}");
        }
        assert_eq!(place(u32::MAX), PLACES - 1);
    }

    #[test]
    fn the_middle_most_and_worst() {
        let mut t = Times::default();
        assert_eq!(t.to_string(), "none");
        for ms in 1..=100 {
            t.add(Duration::from_millis(ms));
        }
        let near = |d: Duration, ms: u128| d.as_millis() >= ms && d.as_millis() <= ms + ms / 8;
        assert!(near(t.at(50), 50) && near(t.at(95), 95), "{t}");
        assert!(t.to_string().ends_with("/100.0 ms"), "{t}");
        let mut one = Times::default();
        one.add(Duration::from_micros(1700));
        assert_eq!(one.to_string(), "1.7/1.7/1.7 ms");
    }

    #[test]
    fn answers_are_to_the_first_input_waiting() {
        let zero = Instant::now();
        let at = |ms| zero + Duration::from_millis(ms);
        let mut a = Answers::default();
        // A change nobody asked for.
        assert_eq!(a.looked(at(0), true), None);
        a.moved(at(10));
        a.moved(at(18));
        assert_eq!(a.looked(at(19), false), None);
        assert_eq!(a.looked(at(24), true), Some(at(10)));
        assert_eq!(a.noticed.to_string(), "14.0/14.0/14.0 ms");
        assert_eq!((a.moves.count(), a.noticed.count()), (1, 1));
        // Nothing came of it; the clock that ticks later is no answer.
        a.asked(at(30));
        assert_eq!(a.looked(at(140), false), None);
        assert_eq!(a.looked(at(150), true), None);
        a.asked(at(200));
        assert_eq!(a.looked(at(900), true), None);
        assert_eq!(a.noticed.count(), 1);
    }
}
