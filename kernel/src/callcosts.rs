//! Where the time of a system call goes outside its service, part by part
//! (`callcosts` on the kernel command line): a program that calls the
//! kernel a million times pays the path a million times, whatever the
//! service. Printed at the end of a run (`stats: call path: ...`), with
//! what the kernel's own primitives cost on this machine beside it, so
//! that a part can be read as so many locks or clock reads.
//!
//! Off (the default) it costs one load a call: the dispatcher is compiled
//! twice, and the plain copy has no marks in it.

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::counters::Counters;

/// A part of the path. A part's time ends at its mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Part {
    /// Finding the calling thread's object and its process.
    Caller,
    /// Finding the service.
    Lookup,
    /// What is recorded before it runs: the clock, the flight recorder,
    /// the registers a dump or a handover reads.
    Before,
    /// The service.
    Service,
    /// A service that mostly sleeps (`nt::stats::is_wait`).
    Wait,
    /// What is recorded after it, and what the call may have left to do:
    /// special APCs, writing back.
    After,
    /// The counters, the ledger's check, the event stream's.
    Count,
    /// The way back to user mode: NtContinue's registers, the return hook
    /// (termination, suspension, a handover's hold).
    Return,
}

const PARTS: [(Part, &str); 8] = [
    (Part::Caller, "caller"),
    (Part::Lookup, "lookup"),
    (Part::Before, "before"),
    (Part::Service, "service"),
    (Part::Wait, "wait"),
    (Part::After, "after"),
    (Part::Count, "count"),
    (Part::Return, "return"),
];

static ARMED: AtomicBool = AtomicBool::new(false);
static COSTS: Counters<{ PARTS.len() }> = Counters::new();

/// Whether `callcosts` is on.
#[inline]
pub fn armed() -> bool {
    ARMED.load(Ordering::Relaxed)
}

/// Turns it on, after measuring the primitives (`Units`).
pub fn arm() {
    Units::measure();
    ARMED.store(true, Ordering::Relaxed);
}

/// The path of one call: each `mark` ends a part. With `ON` false nothing
/// is measured and nothing is compiled in.
pub struct Path<const ON: bool>(u64);

impl<const ON: bool> Path<ON> {
    #[inline(always)]
    pub fn start() -> Self {
        Path(if ON { cycles() } else { 0 })
    }

    /// The time since the last mark was `part`'s.
    #[inline(always)]
    pub fn mark(&mut self, part: Part) {
        if ON {
            COSTS.add(part as usize, cycles().wrapping_sub(self.0));
            // Read again: what counting it cost is no part's.
            self.0 = cycles();
        }
    }
}

/// The machine's cycle counter; host builds have the clock.
#[cfg(all(metal, not(test)))]
#[inline(always)]
fn cycles() -> u64 {
    crate::arch::cpu::cycles()
}
#[cfg(not(all(metal, not(test))))]
fn cycles() -> u64 {
    crate::nt::platform::monotonic_ns()
}

#[cfg(all(metal, not(test)))]
fn to_ns(cycles: u64) -> u64 {
    crate::time::cycles_to_ns(cycles)
}
#[cfg(not(all(metal, not(test))))]
fn to_ns(ns: u64) -> u64 {
    ns
}

/// What the primitives the path is made of cost, in cycles of a thousand
/// runs each, measured when `callcosts` is armed.
struct Units;

const UNITS: [&str; 4] =
    ["reading the counter", "reading the clock", "a free lock", "the current thread's id"];
static UNIT_COSTS: [AtomicU64; UNITS.len()] = [const { AtomicU64::new(0) }; UNITS.len()];

impl Units {
    fn measure() {
        static LOCK: crate::sync::IrqMutex<u32> = crate::sync::IrqMutex::named("callcosts.unit", 0);
        let runs: [fn(); UNITS.len()] = [
            || {
                core::hint::black_box(cycles());
            },
            || {
                core::hint::black_box(crate::nt::platform::monotonic_ns());
            },
            || *LOCK.lock() += 1,
            || {
                core::hint::black_box(crate::nt::platform::current());
            },
        ];
        for (run, cost) in runs.iter().zip(&UNIT_COSTS) {
            // Once first: what is measured is warm, as on a busy path.
            run();
            let from = cycles();
            for _ in 0..1000 {
                run();
            }
            cost.store(cycles().wrapping_sub(from), Ordering::Relaxed);
        }
    }
}

/// The end-of-run line (`info!("stats: call path: {}", Summary)`).
pub struct Summary;

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Every call that came back passed the return.
        let (calls, _) = COSTS.get(Part::Return as usize);
        write!(f, "{calls} calls; mean ns by part:")?;
        for (part, name) in PARTS {
            let (count, time) = COSTS.get(part as usize);
            write!(f, " {name} {}", to_ns(time) / count.max(1))?;
            if matches!(part, Part::Service | Part::Wait) {
                write!(f, " ({count})")?;
            }
        }
        f.write_str("; here, in ns:")?;
        for (i, (name, cost)) in UNITS.iter().zip(&UNIT_COSTS).enumerate() {
            let comma = if i == 0 { "" } else { "," };
            // The runs were a thousand: nanoseconds of all are picoseconds
            // of one.
            let ps = to_ns(cost.load(Ordering::Relaxed));
            write!(f, "{comma} {name} {}.{}", ps / 1000, ps % 1000 / 100)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parts_are_in_their_order() {
        for (i, (part, _)) in PARTS.iter().enumerate() {
            assert_eq!(*part as usize, i);
        }
    }

    #[test]
    fn a_path_that_is_off_measures_nothing() {
        let mut path = Path::<false>::start();
        path.mark(Part::Caller);
        assert_eq!(path.0, 0);
        assert_eq!(COSTS.get(Part::Caller as usize), (0, 0));
    }
}
