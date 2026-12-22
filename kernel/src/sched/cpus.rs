//! gala's processors where the host gives the kernel threads but no
//! processors of its own (the web platform: Web Workers): which program
//! thread runs on which of N processors, as plain data, so that host unit
//! tests drive it. The glue is kernel/src/web/cpus.rs; the design is
//! ARCHITECTURE "The web platform", "Processors".
//!
//! A processor is held by at most one thread; a thread that wants one
//! takes a free one its affinity allows (the one it last ran on first),
//! else waits in one queue, in order. The policy is the kernel
//! scheduler's (`sched`): round robin, a quantum of `QUANTUM_TICKS`,
//! affinity as a hard mask. A thread gives its processor up at the
//! scheduling points the glue calls: a wait, a sleep, a yield, its end,
//! and a check (`point`) at each system call's return and each budget end
//! of its interpreter, where a spent quantum or a mask that no longer
//! allows its processor hands it on.
//!
//! Invariants (checked by `check`, which the tests run after every step):
//! - a thread is on at most one processor, and never both on one and
//!   queued;
//! - work conserving: no processor is free while a queued thread's mask
//!   allows it;
//! - a thread runs only on a processor its mask allows, but between the
//!   mask's change and its next scheduling point (`point` moves it).
//!
//! Nothing here reads a clock or blocks: times are given.

// Only in host tests and the web platform (std's allocator; a failure
// aborts there, as everywhere in the platform's own bookkeeping: see
// kernel/src/web/mod.rs).
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// A thread, by the platform's id.
pub type Tid = u32;

/// At most this many processors (a mask is a `u64`).
pub const MAX: usize = 64;

/// A processor's thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Running {
    pub tid: Tid,
    /// Its affinity (only processors that exist).
    pub mask: u64,
    /// When it got the processor, and when its current quantum started.
    pub since: u64,
    pub slice: u64,
}

/// A thread waiting for a processor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Queued {
    pub tid: Tid,
    pub mask: u64,
    /// The processor it ran on last (preferred when free).
    pub last: Option<u32>,
    /// Since when it waits.
    pub since: u64,
}

/// Who was given a processor by a step (the glue tells it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub tid: Tid,
    pub cpu: u32,
    /// How long it waited for it.
    pub waited: u64,
}

/// What `acquire` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acquired {
    /// A free processor, at once.
    Now(u32),
    /// Every processor its mask allows is busy: it is queued, and a later
    /// step grants it one.
    Queued,
}

/// Why `point` handed a processor on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moved {
    /// Its quantum was spent and a queued thread may run there.
    Preempted,
    /// Its mask no longer allows the processor it is on.
    Migrated,
    /// It yielded and a queued thread may run there.
    Yielded,
}

/// What a scheduling point did to the thread on processor `cpu`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Point {
    /// It keeps its processor.
    Stays,
    /// It gave it up (to `next`, if a queued thread took it) and now
    /// holds `now`: another free processor at once, or none (queued).
    Moved { why: Moved, next: Option<Grant>, now: Acquired },
}

/// Counts of what the processors did (the end-of-run report).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Times a thread was given a processor (its context switches).
    pub switches: u64,
    /// Of them, after waiting in the queue.
    pub queued: u64,
    pub preempted: u64,
    pub migrated: u64,
    pub yielded: u64,
    /// The longest wait in the queue, and whose.
    pub longest_wait: u64,
    pub longest_tid: Tid,
}

pub struct Processors {
    cpus: Vec<Option<Running>>,
    queue: VecDeque<Queued>,
    counts: Counts,
}

impl Processors {
    /// `n` processors (1 to `MAX`).
    pub fn new(n: u32) -> Self {
        let n = (n as usize).clamp(1, MAX);
        Processors {
            cpus: (0..n).map(|_| None).collect(),
            queue: VecDeque::new(),
            counts: Counts::default(),
        }
    }

    pub fn count(&self) -> u32 {
        self.cpus.len() as u32
    }

    /// The processors that exist, as a mask.
    pub fn online(&self) -> u64 {
        match self.cpus.len() {
            MAX => u64::MAX,
            n => (1u64 << n) - 1,
        }
    }

    /// `mask` limited to the processors that exist; all of them when it
    /// names none (the NT layer refuses such a mask before it gets here).
    pub fn effective(&self, mask: u64) -> u64 {
        match mask & self.online() {
            0 => self.online(),
            m => m,
        }
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    pub fn running(&self, cpu: u32) -> Option<Running> {
        self.cpus.get(cpu as usize).copied().flatten()
    }

    pub fn queue(&self) -> impl Iterator<Item = &Queued> {
        self.queue.iter()
    }

    pub fn queue_len(&self) -> usize {
        self.queue.len()
    }

    /// The processor `tid` is on.
    pub fn cpu_of(&self, tid: Tid) -> Option<u32> {
        self.cpus.iter().position(|r| r.is_some_and(|r| r.tid == tid)).map(|c| c as u32)
    }

    fn put(&mut self, cpu: u32, tid: Tid, mask: u64, now: u64) {
        self.cpus[cpu as usize] = Some(Running { tid, mask, since: now, slice: now });
        self.counts.switches += 1;
    }

    /// A free processor `mask` allows, `last` first.
    fn free_for(&self, mask: u64, last: Option<u32>) -> Option<u32> {
        if let Some(l) = last
            && mask & (1 << l) != 0
            && self.cpus.get(l as usize).is_some_and(Option::is_none)
        {
            return Some(l);
        }
        (0..self.cpus.len() as u32)
            .find(|&c| mask & (1 << c) != 0 && self.cpus[c as usize].is_none())
    }

    /// Thread `tid` (not on a processor, not queued) wants one.
    pub fn acquire(&mut self, tid: Tid, mask: u64, last: Option<u32>, now: u64) -> Acquired {
        let mask = self.effective(mask);
        match self.free_for(mask, last) {
            Some(cpu) => {
                self.put(cpu, tid, mask, now);
                Acquired::Now(cpu)
            }
            None => {
                self.queue.push_back(Queued { tid, mask, last, since: now });
                Acquired::Queued
            }
        }
    }

    /// Hands free processor `cpu` to the first queued thread its mask
    /// allows, if any.
    fn hand_on(&mut self, cpu: u32, now: u64) -> Option<Grant> {
        let at = self.queue.iter().position(|q| q.mask & (1 << cpu) != 0)?;
        let q = self.queue.remove(at)?;
        self.put(cpu, q.tid, q.mask, now);
        let waited = now.saturating_sub(q.since);
        self.counts.queued += 1;
        if waited > self.counts.longest_wait {
            self.counts.longest_wait = waited;
            self.counts.longest_tid = q.tid;
        }
        Some(Grant { tid: q.tid, cpu, waited })
    }

    /// The thread on `cpu` gives it up (a wait, a sleep, its end): the
    /// next queued thread its mask allows gets it.
    pub fn release(&mut self, cpu: u32, now: u64) -> Option<Grant> {
        let slot = self.cpus.get_mut(cpu as usize)?;
        slot.take()?;
        self.hand_on(cpu, now)
    }

    /// Whether a queued thread may run on `cpu`.
    fn wanted(&self, cpu: u32) -> bool {
        self.queue.iter().any(|q| q.mask & (1 << cpu) != 0)
    }

    /// A scheduling point of the thread on `cpu` (a system call's return,
    /// a budget's end; `yielding`: NtYieldExecution, a zero sleep):
    /// whether it keeps the processor. `quantum` in the units of `now`.
    pub fn point(&mut self, cpu: u32, now: u64, quantum: u64, yielding: bool) -> Point {
        let Some(r) = self.running(cpu) else { return Point::Stays };
        let why = if r.mask & (1 << cpu) == 0 {
            Moved::Migrated
        } else if !self.wanted(cpu) {
            if now.saturating_sub(r.slice) >= quantum {
                // Nobody waits for it: a new quantum.
                if let Some(Some(r)) = self.cpus.get_mut(cpu as usize) {
                    r.slice = now;
                }
            }
            return Point::Stays;
        } else if yielding {
            Moved::Yielded
        } else if now.saturating_sub(r.slice) >= quantum {
            Moved::Preempted
        } else {
            return Point::Stays;
        };
        match why {
            Moved::Preempted => self.counts.preempted += 1,
            Moved::Migrated => self.counts.migrated += 1,
            Moved::Yielded => self.counts.yielded += 1,
        }
        self.cpus[cpu as usize] = None;
        let next = self.hand_on(cpu, now);
        // Round robin: behind every thread that waited before it.
        let now_acq = self.acquire(r.tid, r.mask, Some(cpu), now);
        Point::Moved { why, next, now: now_acq }
    }

    /// Thread `tid`'s affinity is now `mask`. A queued thread may then be
    /// granted a free processor at once (returned); a running one outside
    /// it moves at its next scheduling point (`point`), whose processor
    /// is returned in `Err` for the glue to make it come there soon.
    pub fn set_mask(&mut self, tid: Tid, mask: u64, now: u64) -> Result<Option<Grant>, u32> {
        let mask = self.effective(mask);
        if let Some(cpu) = self.cpu_of(tid) {
            if let Some(Some(r)) = self.cpus.get_mut(cpu as usize) {
                r.mask = mask;
            }
            return if mask & (1 << cpu) == 0 { Err(cpu) } else { Ok(None) };
        }
        let Some(at) = self.queue.iter().position(|q| q.tid == tid) else { return Ok(None) };
        self.queue[at].mask = mask;
        let Some(cpu) = self.free_for(mask, self.queue[at].last) else { return Ok(None) };
        let Some(q) = self.queue.remove(at) else { return Ok(None) };
        self.put(cpu, q.tid, q.mask, now);
        self.counts.queued += 1;
        Ok(Some(Grant { tid, cpu, waited: now.saturating_sub(q.since) }))
    }

    /// Thread `tid` ends while queued (it is no longer wanted there).
    pub fn forget(&mut self, tid: Tid) {
        self.queue.retain(|q| q.tid != tid);
    }

    /// The invariants (module comment): `Err` names the first broken.
    pub fn check(&self) -> Result<(), &'static str> {
        let mut seen = Vec::new();
        for r in self.cpus.iter().flatten() {
            if seen.contains(&r.tid) {
                return Err("a thread on two processors");
            }
            seen.push(r.tid);
        }
        for q in &self.queue {
            if seen.contains(&q.tid) {
                return Err("a thread both on a processor and queued (or queued twice)");
            }
            seen.push(q.tid);
            if (0..self.count()).any(|c| q.mask & (1 << c) != 0 && self.cpus[c as usize].is_none())
            {
                return Err("a processor free while a queued thread may run there");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q: u64 = 10;

    fn ok(p: &Processors) {
        if let Err(e) = p.check() {
            panic!("{e}");
        }
    }

    #[test]
    fn free_processors_are_taken_then_threads_queue() {
        let mut p = Processors::new(2);
        assert_eq!(p.acquire(1, 0, None, 0), Acquired::Now(0));
        assert_eq!(p.acquire(2, 0, None, 0), Acquired::Now(1));
        assert_eq!(p.acquire(3, 0, None, 0), Acquired::Queued);
        ok(&p);
        // A wait hands the processor to the queued thread.
        assert_eq!(p.release(0, 5), Some(Grant { tid: 3, cpu: 0, waited: 5 }));
        ok(&p);
        assert_eq!(p.counts().switches, 3);
        assert_eq!(p.counts().queued, 1);
    }

    #[test]
    fn the_last_processor_is_preferred() {
        let mut p = Processors::new(4);
        assert_eq!(p.acquire(1, 0, Some(2), 0), Acquired::Now(2));
        assert_eq!(p.acquire(2, 0, Some(2), 0), Acquired::Now(0));
        ok(&p);
    }

    #[test]
    fn a_spent_quantum_hands_on_only_to_a_waiting_thread() {
        let mut p = Processors::new(1);
        p.acquire(1, 0, None, 0);
        // Nobody waits: it keeps the processor, whatever the time.
        assert_eq!(p.point(0, 3 * Q, Q, false), Point::Stays);
        p.acquire(2, 0, None, 3 * Q);
        // Its new quantum started at 3Q.
        assert_eq!(p.point(0, 3 * Q + 1, Q, false), Point::Stays);
        let got = p.point(0, 4 * Q, Q, false);
        assert_eq!(
            got,
            Point::Moved {
                why: Moved::Preempted,
                next: Some(Grant { tid: 2, cpu: 0, waited: Q }),
                now: Acquired::Queued
            }
        );
        ok(&p);
        // Round robin: 1 runs again at 2's quantum's end.
        assert!(matches!(
            p.point(0, 5 * Q, Q, false),
            Point::Moved { next: Some(Grant { tid: 1, .. }), .. }
        ));
        ok(&p);
        assert_eq!(p.counts().preempted, 2);
    }

    #[test]
    fn more_threads_than_processors_all_run_in_turn() {
        // 7 threads on 3 processors, each needing 5 quanta of work: every
        // one finishes, and no processor idles while one waits.
        let mut p = Processors::new(3);
        let mut left = [5u32; 7];
        for t in 0..7 {
            p.acquire(t, 0, None, 0);
        }
        ok(&p);
        let mut now = 0;
        while left.iter().any(|&l| l > 0) {
            now += Q;
            for cpu in 0..3 {
                let Some(r) = p.running(cpu) else { continue };
                left[r.tid as usize] = left[r.tid as usize].saturating_sub(1);
                if left[r.tid as usize] == 0 {
                    p.release(cpu, now);
                } else {
                    p.point(cpu, now, Q, false);
                }
                ok(&p);
            }
            assert!(now < 100 * Q, "starved: {left:?}");
        }
        // 35 quanta on 3 processors: 12 rounds at most.
        assert!(now <= 12 * Q, "{now}");
    }

    #[test]
    fn affinity_is_a_hard_mask() {
        let mut p = Processors::new(2);
        assert_eq!(p.acquire(1, 0b10, None, 0), Acquired::Now(1));
        // Processor 0 is free, but not for it.
        assert_eq!(p.acquire(2, 0b10, None, 0), Acquired::Queued);
        ok(&p);
        assert_eq!(p.acquire(3, 0, None, 0), Acquired::Now(0));
        // 0's release goes to nobody: 2 may not run there.
        assert_eq!(p.release(0, 1), None);
        ok(&p);
        // A mask naming no processor that exists is all of them.
        assert_eq!(p.acquire(4, 0b100, None, 1), Acquired::Now(0));
        ok(&p);
    }

    #[test]
    fn a_queued_thread_whose_mask_grows_takes_a_free_processor() {
        let mut p = Processors::new(2);
        p.acquire(1, 0b01, None, 0);
        assert_eq!(p.acquire(2, 0b01, None, 0), Acquired::Queued);
        assert_eq!(p.set_mask(2, 0b11, 4), Ok(Some(Grant { tid: 2, cpu: 1, waited: 4 })));
        ok(&p);
    }

    #[test]
    fn a_running_thread_pinned_elsewhere_moves_at_its_next_point() {
        let mut p = Processors::new(2);
        p.acquire(1, 0, None, 0);
        assert_eq!(p.set_mask(1, 0b10, 1), Err(0));
        assert_eq!(
            p.point(0, 2, Q, false),
            Point::Moved { why: Moved::Migrated, next: None, now: Acquired::Now(1) }
        );
        ok(&p);
        assert_eq!(p.cpu_of(1), Some(1));
        // Pinned back where it is: nothing to do.
        assert_eq!(p.set_mask(1, 0b10, 3), Ok(None));
        assert_eq!(p.counts().migrated, 1);
    }

    #[test]
    fn a_yield_hands_on_only_to_a_waiting_thread() {
        let mut p = Processors::new(1);
        p.acquire(1, 0, None, 0);
        assert_eq!(p.point(0, 1, Q, true), Point::Stays);
        p.acquire(2, 0, None, 1);
        assert!(matches!(
            p.point(0, 2, Q, true),
            Point::Moved {
                why: Moved::Yielded,
                next: Some(Grant { tid: 2, .. }),
                now: Acquired::Queued
            }
        ));
        ok(&p);
    }

    #[test]
    fn a_thread_that_ends_queued_is_forgotten() {
        let mut p = Processors::new(1);
        p.acquire(1, 0, None, 0);
        p.acquire(2, 0, None, 0);
        p.forget(2);
        assert_eq!(p.release(0, 1), None);
        ok(&p);
    }
}
