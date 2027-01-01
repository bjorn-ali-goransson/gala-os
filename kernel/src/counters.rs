//! Counters every processor adds to without touching another's cache
//! line: each processor has a shard of its own (`SHARDS` of them, shared
//! by processors equal modulo it), and a reader sums them. What is counted
//! on every system call, fault and tick is counted here: one shared
//! counter would be a cache line all processors fight for, and would slow
//! what it measures.

use core::sync::atomic::{AtomicU64, Ordering};

/// Shards. A machine with more processors shares them.
const SHARDS: usize = 16;

/// Events and their time.
struct Counter {
    count: AtomicU64,
    time: AtomicU64,
}

/// One processor's counters, on cache lines of their own.
#[repr(align(64))]
struct Shard<const N: usize>([Counter; N]);

/// `N` counters of events and their time, in whatever unit the caller
/// adds (nanoseconds, or cycles where a clock read's division would cost
/// more than what is measured: `time::cycles_to_ns` when read).
pub struct Counters<const N: usize>([Shard<N>; SHARDS]);

impl<const N: usize> Default for Counters<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Counters<N> {
    pub const fn new() -> Self {
        Self(
            [const {
                Shard([const { Counter { count: AtomicU64::new(0), time: AtomicU64::new(0) } }; N])
            }; SHARDS],
        )
    }

    /// Counts one event of counter `i` that took `time`. An index out of
    /// range counts nothing.
    #[inline]
    pub fn add(&self, i: usize, time: u64) {
        if let Some(c) = self.0[shard()].0.get(i) {
            c.count.fetch_add(1, Ordering::Relaxed);
            c.time.fetch_add(time, Ordering::Relaxed);
        }
    }

    /// Counter `i`'s events and their time, over all processors.
    pub fn get(&self, i: usize) -> (u64, u64) {
        self.0.iter().filter_map(|s| s.0.get(i)).fold((0, 0), |(count, time), c| {
            (count + c.count.load(Ordering::Relaxed), time + c.time.load(Ordering::Relaxed))
        })
    }
}

/// This processor's shard. The caller may move to another processor right
/// after: it then adds to a neighbour's shard once, which costs a cache
/// miss and loses nothing (the additions are atomic).
#[cfg(all(metal, not(test)))]
fn shard() -> usize {
    crate::arch::percpu::cpu_index() as usize % SHARDS
}

/// Host unit tests, gala-um and the browser: one shard.
#[cfg(not(all(metal, not(test))))]
fn shard() -> usize {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_are_apart_and_summed() {
        let c: Counters<3> = Counters::new();
        c.add(0, 5);
        c.add(2, 7);
        c.add(2, 1);
        c.add(3, 100); // out of range: nothing
        assert_eq!((c.get(0), c.get(1), c.get(2), c.get(3)), ((1, 5), (0, 0), (2, 8), (0, 0)));
    }

    #[test]
    fn a_shard_shares_no_cache_line() {
        assert_eq!(core::mem::align_of::<Shard<1>>(), 64);
        assert_eq!(core::mem::size_of::<Shard<5>>() % 64, 0);
    }
}
