//! Threads that go before others. A program with a rhythm to keep (sound,
//! video, a device's control loop) asks for it, and the kernel then gives
//! such a thread a CPU the moment it is ready, whatever else runs.
//!
//! That is a power over every other program, so it has a limit that no
//! thread can lift: of each second of a CPU, urgent threads get at most
//! `MOST_TICKS` ticks before all threads share its rest in turns. An urgent
//! thread in an endless loop slows the machine down, and does not stop it
//! (Linux keeps the same twentieth free: `sched_rt_runtime_us`).

/// How urgent a thread is: level 0 is an ordinary one, and a higher level
/// goes before every lower one (Linux's static priorities, 1 to 99).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Urgency {
    level: u8,
    /// Equals take turns of a quantum each; else a thread keeps its CPU
    /// until it waits, yields, or a more urgent one comes.
    in_turns: bool,
}

/// The highest level.
pub const MOST_LEVEL: u8 = 99;

impl Urgency {
    pub const ORDINARY: Urgency = Urgency { level: 0, in_turns: true };

    /// `level` is cut to `MOST_LEVEL`; 0 is `ORDINARY`, which takes turns.
    pub fn new(level: u8, in_turns: bool) -> Urgency {
        Urgency { level: level.min(MOST_LEVEL), in_turns: in_turns || level == 0 }
    }

    pub fn level(self) -> u8 {
        self.level
    }

    pub fn in_turns(self) -> bool {
        self.in_turns
    }

    pub fn is_urgent(self) -> bool {
        self.level > 0
    }
}

/// The ticks of a period, and the most of them urgent threads may use.
const PERIOD_TICKS: u32 = 1000;
const MOST_TICKS: u32 = 950;

/// How a CPU's time went in this period.
#[derive(Clone, Copy, Debug)]
pub(super) struct Share {
    ticks: u32,
    urgent: u32,
}

impl Share {
    pub(super) const NEW: Share = Share { ticks: 0, urgent: 0 };

    /// One tick went by, with an urgent thread on the CPU or not. Whether
    /// the urgent ones have just used up their share.
    pub(super) fn tick(&mut self, urgent: bool) -> bool {
        if self.ticks >= PERIOD_TICKS {
            *self = Share::NEW;
        }
        self.ticks += 1;
        let before = self.used_up();
        self.urgent += u32::from(urgent && !before);
        self.used_up() && !before
    }

    pub(super) fn used_up(&self) -> bool {
        self.urgent >= MOST_TICKS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_endless_urgent_thread_leaves_a_twentieth() {
        let (mut share, mut urgent, mut told) = (Share::NEW, 0, 0);
        for _ in 0..3 * PERIOD_TICKS {
            // It runs whenever it may go first.
            let runs = !share.used_up();
            urgent += u32::from(runs);
            told += u32::from(share.tick(runs));
        }
        assert_eq!((urgent, told), (3 * MOST_TICKS, 3));
    }

    #[test]
    fn short_urgent_work_is_never_held_up() {
        let mut share = Share::NEW;
        for n in 0..10 * PERIOD_TICKS {
            assert!(!share.tick(n % 10 < 9) && !share.used_up());
        }
    }

    #[test]
    fn level_0_is_an_ordinary_thread() {
        assert_eq!(Urgency::new(0, false), Urgency::ORDINARY);
        assert!(!Urgency::ORDINARY.is_urgent() && Urgency::new(1, false).is_urgent());
        assert_eq!(Urgency::new(255, true).level(), MOST_LEVEL);
    }
}
