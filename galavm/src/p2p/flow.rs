//! How many pictures may be on their way. The visitor's page says when it
//! has drawn one; what it draws a second is the line's speed, the quickest
//! answer its distance. Twice what fits on the line at once is let out, so
//! the line is kept busy while no more than a round trip of old pictures
//! ever waits in it. Only a picture that left alone measures the distance:
//! the others wait for those before them. A line that is never quiet is
//! let run empty now and then for that.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Let out before anything is known of the line.
const START: f64 = 64.0 * 1024.0;
/// Pictures out at once, however small.
const MOST: usize = 32;
/// Speeds older than this many answers, and distances older than this
/// many pictures that left alone, are forgotten: a line changes.
const SPEEDS: usize = 64;
const TRIPS: usize = 8;
/// The distance is measured anew at least this often.
const MEASURED: Duration = Duration::from_secs(10);

struct Out {
    number: u32,
    bytes: usize,
    at: Instant,
    /// Bytes drawn when it left.
    drawn: u64,
    /// Nothing else was on its way.
    alone: bool,
}

#[derive(Default)]
pub struct Flow {
    out: VecDeque<Out>,
    waiting: usize,
    drawn: u64,
    /// Bytes a second and seconds, as the answers measured them.
    speeds: VecDeque<f64>,
    trips: VecDeque<f64>,
    measured: Option<Instant>,
}

fn keep(seen: &mut VecDeque<f64>, most: usize, one: f64) {
    if seen.len() == most {
        seen.pop_front();
    }
    seen.push_back(one);
}

impl Flow {
    /// Picture `number` begins to leave, with its first `bytes`.
    pub fn sent(&mut self, number: u32, bytes: usize, now: Instant) {
        self.waiting += bytes;
        let alone = self.out.is_empty();
        self.out.push_back(Out { number, bytes, at: now, drawn: self.drawn, alone });
    }

    /// So many more bytes of the picture that left last.
    pub fn more(&mut self, bytes: usize) {
        if let Some(o) = self.out.back_mut() {
            o.bytes += bytes;
            self.waiting += bytes;
        }
    }

    /// The page has drawn picture `number` and all before it.
    pub fn answered(&mut self, number: u32, now: Instant) {
        while let Some(o) = self.out.pop_front_if(|o| number.wrapping_sub(o.number) < 1 << 31) {
            self.waiting -= o.bytes;
            self.drawn += o.bytes as u64;
            if o.number == number {
                let took = now.saturating_duration_since(o.at).as_secs_f64().max(1e-4);
                keep(&mut self.speeds, SPEEDS, (self.drawn - o.drawn) as f64 / took);
                if o.alone {
                    keep(&mut self.trips, TRIPS, took);
                    self.measured = Some(now);
                }
            }
        }
    }

    /// Bytes a second, and the line's round trip with the page's drawing.
    pub fn line(&self) -> Option<(f64, Duration)> {
        let speed = self.speeds.iter().copied().reduce(f64::max)?;
        let trip = self.trips.iter().copied().reduce(f64::min)?;
        Some((speed, Duration::from_secs_f64(trip)))
    }

    /// Whether another picture may leave.
    pub fn open(&self, now: Instant) -> bool {
        if self.measured.is_some_and(|m| now.saturating_duration_since(m) > MEASURED) {
            return self.out.is_empty();
        }
        let fits = self
            .line()
            .map_or(START, |(speed, trip)| (2.0 * speed * trip.as_secs_f64()).max(START));
        self.out.is_empty() || (self.out.len() < MOST && (self.waiting as f64) < fits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line of `speed` bytes a second and `trip` there and back, with
    /// pictures of `size` always ready: pictures a second, and the age of
    /// the last one when drawn.
    fn line(speed: f64, trip: f64, size: usize) -> (f64, f64) {
        let zero = Instant::now();
        let mut flow = Flow::default();
        let (mut free, mut now) = (0.0f64, 0.0f64);
        let mut answers: VecDeque<(f64, u32, f64)> = VecDeque::new();
        let (mut number, mut drawn, mut age) = (0, 0, 0.0);
        while now < 20.0 {
            while let Some((at, n, left)) = answers.pop_front_if(|a| a.0 <= now) {
                flow.answered(n, zero + Duration::from_secs_f64(at));
                (drawn, age) = (drawn + 1, at - trip / 2.0 - left);
            }
            if flow.open(zero + Duration::from_secs_f64(now)) {
                number += 1;
                flow.sent(number, size, zero + Duration::from_secs_f64(now));
                free = free.max(now) + size as f64 / speed;
                answers.push_back((free + trip, number, now));
            }
            now += 0.001;
        }
        (f64::from(drawn) / 20.0, age)
    }

    #[test]
    fn keeps_a_line_busy_and_its_queue_short() {
        // (bytes a second, trip, picture): a home line, a far one, a slow
        // one, a near one.
        for (speed, trip, size) in [
            (2.5e6, 0.04, 30_000),
            (2.5e6, 0.2, 30_000),
            (1.2e5, 0.08, 20_000),
            (1e7, 0.002, 9_000),
        ] {
            let (rate, age) = line(speed, trip, size);
            let could = (speed / size as f64).min(1000.0);
            assert!(rate > could * 0.85, "{speed} {trip}: {rate} of {could} a second");
            let most = 1.6 * trip + 64.0 * 1024.0 / speed + 2.0 * size as f64 / speed + 0.01;
            assert!(age < most, "{speed} {trip}: {age} s old, not under {most}");
        }
    }

    #[test]
    fn a_big_picture_leaves_alone() {
        let now = Instant::now();
        let mut f = Flow::default();
        assert!(f.open(now));
        f.sent(1, 5 << 20, now);
        assert!(!f.open(now));
        f.answered(1, now + Duration::from_secs(4));
        assert!(f.open(now));
        // An answer to nothing sent changes nothing.
        f.answered(9, now);
        assert_eq!(f.waiting, 0);
    }
}
