//! COMMTIMEOUTS (SERIAL_TIMEOUTS) and what they make a read or a write
//! wait for, as Microsoft's documentation of COMMTIMEOUTS gives it. All
//! values are milliseconds; times here are milliseconds since the
//! request started, so the arithmetic is the driver's clock's business.
//!
//! - ReadIntervalTimeout MAXDWORD with both total values 0: the read
//!   returns at once with what has been received, even nothing.
//! - ReadIntervalTimeout and ReadTotalTimeoutMultiplier MAXDWORD with
//!   ReadTotalTimeoutConstant between 0 and MAXDWORD: the read returns as
//!   soon as there is a byte (at once if there is one), or with nothing
//!   once the constant has passed.
//! - Otherwise the read waits for all it asked for, ended early by the
//!   total timeout (multiplier times the bytes asked for, plus the
//!   constant; neither: none) or by the interval timeout (the longest
//!   wait between two bytes, counted from the first byte; 0: none).
//! - A write's total timeout is the write multiplier times its bytes plus
//!   the write constant (neither: none).
//!
//! A read or write that a timeout ends completes with STATUS_TIMEOUT and
//! the bytes done (ReadFile and WriteFile return TRUE with fewer bytes).

use crate::nt::status::NtStatus;

pub const MAXDWORD: u32 = u32::MAX;

/// SERIAL_TIMEOUTS, in its order.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Timeouts {
    pub read_interval: u32,
    pub read_multiplier: u32,
    pub read_constant: u32,
    pub write_multiplier: u32,
    pub write_constant: u32,
}

/// What a read does next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// It completes with this status.
    Done(NtStatus),
    /// It waits for more, until this time at the latest (None: for ever).
    Wait(Option<u64>),
}

impl Timeouts {
    pub const LEN: usize = 20;

    pub fn from_bytes(b: &[u8; Self::LEN]) -> Timeouts {
        let at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        Timeouts {
            read_interval: at(0),
            read_multiplier: at(4),
            read_constant: at(8),
            write_multiplier: at(12),
            write_constant: at(16),
        }
    }

    pub fn to_bytes(self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        for (i, v) in [
            self.read_interval,
            self.read_multiplier,
            self.read_constant,
            self.write_multiplier,
            self.write_constant,
        ]
        .into_iter()
        .enumerate()
        {
            b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    /// Whether a port takes these: not all three read values MAXDWORD
    /// (a read that would return as soon as a byte came and wait for ever
    /// for it).
    pub fn valid(&self) -> bool {
        !(self.read_interval == MAXDWORD
            && self.read_multiplier == MAXDWORD
            && self.read_constant == MAXDWORD)
    }

    /// What a read of `want` bytes that has `got` of them does at `now`,
    /// its last byte having come at `last` (all since the read started).
    pub fn read_step(&self, want: u64, got: u64, now: u64, last: Option<u64>) -> Step {
        if got >= want {
            return Step::Done(NtStatus::SUCCESS);
        }
        // At once with what is there.
        if self.read_interval == MAXDWORD && self.read_multiplier == 0 && self.read_constant == 0 {
            return Step::Done(NtStatus::SUCCESS);
        }
        // As soon as there is anything; the constant for the first byte.
        if self.read_interval == MAXDWORD
            && self.read_multiplier == MAXDWORD
            && self.read_constant > 0
            && self.read_constant < MAXDWORD
        {
            if got > 0 {
                return Step::Done(NtStatus::SUCCESS);
            }
            let until = u64::from(self.read_constant);
            return if now >= until {
                Step::Done(NtStatus::TIMEOUT)
            } else {
                Step::Wait(Some(until))
            };
        }
        let total = (self.read_multiplier != 0 || self.read_constant != 0).then(|| {
            u64::from(self.read_multiplier)
                .saturating_mul(want)
                .saturating_add(u64::from(self.read_constant))
        });
        let interval = match (self.read_interval, last) {
            (0, _) | (_, None) => None,
            (ms, Some(last)) => Some(last.saturating_add(u64::from(ms))),
        };
        let until = match (total, interval) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        match until {
            Some(until) if now >= until => Step::Done(NtStatus::TIMEOUT),
            until => Step::Wait(until),
        }
    }

    /// When a write of `len` bytes times out (since it started), if ever.
    pub fn write_deadline(&self, len: u64) -> Option<u64> {
        (self.write_multiplier != 0 || self.write_constant != 0).then(|| {
            u64::from(self.write_multiplier)
                .saturating_mul(len)
                .saturating_add(u64::from(self.write_constant))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(values: [u32; 5]) -> Timeouts {
        let mut b = [0u8; Timeouts::LEN];
        for (i, v) in values.iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
        Timeouts::from_bytes(&b)
    }

    #[test]
    fn the_layout_is_serial_timeouts() {
        let x = t([1, 2, 3, 4, 5]);
        assert_eq!(
            x,
            Timeouts {
                read_interval: 1,
                read_multiplier: 2,
                read_constant: 3,
                write_multiplier: 4,
                write_constant: 5
            }
        );
        assert_eq!(Timeouts::from_bytes(&x.to_bytes()), x);
    }

    #[test]
    fn maxdword_and_zeroes_return_at_once_even_with_nothing() {
        let x = t([MAXDWORD, 0, 0, 0, 0]);
        assert_eq!(x.read_step(10, 0, 0, None), Step::Done(NtStatus::SUCCESS));
        assert_eq!(x.read_step(10, 3, 0, Some(0)), Step::Done(NtStatus::SUCCESS));
    }

    #[test]
    fn the_first_byte_ends_a_read_that_waits_for_any() {
        let x = t([MAXDWORD, MAXDWORD, 500, 0, 0]);
        assert_eq!(x.read_step(10, 0, 0, None), Step::Wait(Some(500)));
        assert_eq!(x.read_step(10, 1, 20, Some(20)), Step::Done(NtStatus::SUCCESS));
        assert_eq!(x.read_step(10, 0, 500, None), Step::Done(NtStatus::TIMEOUT));
    }

    #[test]
    fn the_total_timeout_grows_with_the_bytes_asked_for() {
        let x = t([0, 10, 100, 0, 0]);
        assert_eq!(x.read_step(5, 0, 0, None), Step::Wait(Some(150)));
        assert_eq!(x.read_step(5, 2, 149, Some(40)), Step::Wait(Some(150)));
        assert_eq!(x.read_step(5, 2, 150, Some(40)), Step::Done(NtStatus::TIMEOUT));
        assert_eq!(x.read_step(5, 5, 10, Some(10)), Step::Done(NtStatus::SUCCESS));
    }

    #[test]
    fn the_interval_counts_from_the_last_byte_and_only_after_the_first() {
        let x = t([100, 0, 5000, 0, 0]);
        // Nothing yet: only the total.
        assert_eq!(x.read_step(64, 0, 0, None), Step::Wait(Some(5000)));
        // A byte at 30: until 130.
        assert_eq!(x.read_step(64, 4, 30, Some(30)), Step::Wait(Some(130)));
        assert_eq!(x.read_step(64, 4, 130, Some(30)), Step::Done(NtStatus::TIMEOUT));
        // The interval alone, with no total: nothing ends a read before
        // its first byte.
        let x = t([100, 0, 0, 0, 0]);
        assert_eq!(x.read_step(64, 0, 9999, None), Step::Wait(None));
    }

    #[test]
    fn all_zero_waits_for_every_byte() {
        let x = Timeouts::default();
        assert_eq!(x.read_step(4, 3, 1_000_000, Some(5)), Step::Wait(None));
        assert_eq!(x.write_deadline(100), None);
    }

    #[test]
    fn a_write_times_out_by_its_multiplier_and_constant() {
        assert_eq!(t([0, 0, 0, 2, 50]).write_deadline(100), Some(250));
        assert!(t([0, 0, 0, MAXDWORD, MAXDWORD]).write_deadline(u64::from(MAXDWORD)).is_some());
    }

    #[test]
    fn a_read_that_could_wait_for_ever_for_any_byte_is_refused() {
        assert!(!t([MAXDWORD, MAXDWORD, MAXDWORD, 0, 0]).valid());
        assert!(t([MAXDWORD, MAXDWORD, 1000, 0, 0]).valid());
    }
}
