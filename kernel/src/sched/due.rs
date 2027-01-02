//! Who is due next: the threads that wait for a time, each at most once,
//! by that time. A binary heap that also knows where each thread's entry
//! is, so that a wait that ends early leaves it without a search. Taking
//! the first costs O(log n) and looking at it nothing, however many
//! threads wait: the tick looks at the threads that are due and no others
//! (it walked the whole thread table before every one of its thousand
//! ticks a second had anything to do).
//!
//! Equal times come out in the order of the threads' slots, so clock
//! control and replay see one order.

use alloc::vec::Vec;

use super::ThreadId;
use crate::mm::heap::TryVec;

/// A thread's place when it has no entry.
const ABSENT: u32 = u32::MAX;

pub(super) struct Due {
    /// A binary heap by `key`, the first entry the earliest.
    heap: Vec<(u64, ThreadId)>,
    /// By thread slot: where its entry is in `heap`.
    place: Vec<u32>,
}

fn key(entry: &(u64, ThreadId)) -> (u64, usize) {
    (entry.0, entry.1.index())
}

impl Due {
    pub(super) const fn new() -> Self {
        Self { heap: Vec::new(), place: Vec::new() }
    }

    /// Makes room for the threads of `slots` slots, so that `set` never
    /// allocates. False without memory.
    pub(super) fn reserve(&mut self, slots: usize) -> bool {
        let more = slots.saturating_sub(self.place.len());
        if self.heap.try_reserve(slots.saturating_sub(self.heap.len())).is_err()
            || self.place.try_reserve(more).is_err()
        {
            return false;
        }
        for _ in 0..more {
            if self.place.try_push(ABSENT).is_err() {
                unreachable!("capacity was reserved");
            }
        }
        true
    }

    /// `id` is due at `time` (in place of the time it had).
    pub(super) fn set(&mut self, id: ThreadId, time: u64) {
        self.clear(id);
        let at = self.heap.len();
        if self.heap.try_push((time, id)).is_err() {
            unreachable!("room for every slot was reserved");
        }
        self.place[id.index()] = at as u32;
        self.up(at);
    }

    /// `id` waits for no time any more.
    pub(super) fn clear(&mut self, id: ThreadId) {
        let Some(place) = self.place.get_mut(id.index()) else { return };
        let at = core::mem::replace(place, ABSENT) as usize;
        if at >= self.heap.len() {
            return;
        }
        self.heap.swap_remove(at);
        if at < self.heap.len() {
            self.place[self.heap[at].1.index()] = at as u32;
            self.up(at);
            self.down(at);
        }
    }

    /// The earliest entry.
    pub(super) fn first(&self) -> Option<(u64, ThreadId)> {
        self.heap.first().copied()
    }

    /// Takes the earliest entry if its time has come at `now`.
    pub(super) fn take(&mut self, now: u64) -> Option<(u64, ThreadId)> {
        let first = self.first().filter(|&(time, _)| time <= now)?;
        self.clear(first.1);
        Some(first)
    }

    fn swap(&mut self, a: usize, b: usize) {
        self.heap.swap(a, b);
        self.place[self.heap[a].1.index()] = a as u32;
        self.place[self.heap[b].1.index()] = b as u32;
    }

    fn up(&mut self, mut at: usize) {
        while at > 0 && key(&self.heap[at]) < key(&self.heap[(at - 1) / 2]) {
            self.swap(at, (at - 1) / 2);
            at = (at - 1) / 2;
        }
    }

    fn down(&mut self, mut at: usize) {
        loop {
            let child = [2 * at + 1, 2 * at + 2]
                .into_iter()
                .filter(|&c| c < self.heap.len())
                .min_by_key(|&c| key(&self.heap[c]));
            match child {
                Some(c) if key(&self.heap[c]) < key(&self.heap[at]) => {
                    self.swap(at, c);
                    at = c;
                }
                _ => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_times_come_out_by_slot() {
        let mut d = Due::new();
        assert!(d.reserve(4));
        for i in [2, 0, 3, 1] {
            d.set(ThreadId::new(i, 0), 7);
        }
        assert_eq!(d.take(6), None);
        for i in 0..4 {
            assert_eq!(d.take(7), Some((7, ThreadId::new(i, 0))));
        }
        assert_eq!(d.first(), None);
    }

    /// Against a plain list, over 100000 random steps.
    #[test]
    fn like_a_sorted_list() {
        const SLOTS: usize = 37;
        let mut d = Due::new();
        assert!(d.reserve(SLOTS));
        let mut list: [Option<u64>; SLOTS] = [None; SLOTS];
        let mut x = 1u64;
        let mut now = 0;
        for _ in 0..100_000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let (what, slot) = ((x >> 60) % 4, (x >> 33) as usize % SLOTS);
            let id = ThreadId::new(slot, 0);
            match what {
                0 | 1 => {
                    let time = now + (x >> 40) % 50;
                    d.set(id, time);
                    list[slot] = Some(time);
                }
                2 => {
                    d.clear(id);
                    list[slot] = None;
                }
                _ => {
                    now += 3;
                    while let Some((time, id)) = d.take(now) {
                        let first = (0..SLOTS)
                            .filter_map(|i| list[i].map(|t| (t, i)))
                            .min()
                            .expect("the list has it too");
                        assert_eq!((time, id.index()), first);
                        list[id.index()] = None;
                    }
                    assert!(list.iter().flatten().all(|&t| t > now));
                }
            }
        }
    }
}
