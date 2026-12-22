//! Frames freed only once no interpreted thread can still reach them
//! (ARCHITECTURE "The x86-64 interpreter", "Deferred frame frees").
//!
//! The x86-64 interpreter (`arch::x64_interp`) reaches a program's
//! memory through a software TLB of frame addresses in the HHDM, checked
//! against the space's generation at each access. An access that checked
//! the generation before another thread unmapped its page still lands in
//! the frame after the unmap; were the frame freed at once and handed to
//! someone else, a store would write into another owner's memory. So a
//! frame that user code may have mapped is freed through here: at once
//! when no thread is inside the interpreter, else retired and freed once
//! every thread that was inside then has left (an epoch scheme, as the
//! x64 JIT's retired blocks: `arch::aarch64::jit`'s `Cache::reclaim`).
//!
//! A thread is inside from `enter` to `leave`: one call of the
//! interpreter (`x64emu::run` or the space's translated code), which ends
//! at the thread's next system call, exception or budget (100,000
//! instructions). A thread outside holds no translation it has not
//! checked against the generation, and it checks it again at its next
//! access after `enter`.
//!
//! Invariant: a frame retired in epoch `e` is freed in epoch `e + 2` or
//! later; the epoch moves from `e` to `e + 1` only when no thread that
//! entered in `e - 1` is still inside. Every thread inside when the frame
//! was retired entered in `e` or before, so it has left.
//!
//! The fast path (`INSIDE`, no lock) is a Dekker pair: `enter` counts the
//! thread, then a fence, then the interpreter reads the generation;
//! `free_user_frame` runs after the unmap moved the generation, then a
//! fence, then reads the count. Either the free sees the thread counted
//! (and retires the frame under the lock), or the thread's next access
//! sees the new generation and drops its stale translation.

use core::sync::atomic::{AtomicU64, Ordering, fence};

use crate::mm::frame::Frame;
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;

/// The epochs and what waits on them: `T` is a frame in the kernel, any
/// value in the host tests.
pub struct Epochs<T> {
    epoch: u64,
    /// Threads inside, by the parity of the epoch they entered in.
    inside: [u32; 2],
    /// What was retired, with its epoch (oldest first).
    retired: alloc::vec::Vec<(u64, T)>,
}

impl<T> Epochs<T> {
    pub const fn new() -> Self {
        Epochs { epoch: 0, inside: [0; 2], retired: alloc::vec::Vec::new() }
    }

    /// A thread goes inside: the parity to give back to `leave`.
    pub fn enter(&mut self) -> u8 {
        let parity = (self.epoch & 1) as u8;
        let slot = &mut self.inside[usize::from(parity)];
        *slot = slot.saturating_add(1);
        parity
    }

    /// A thread counted in `parity` left: what can be freed now goes to
    /// `free`.
    pub fn leave(&mut self, parity: u8, free: impl FnMut(T)) {
        let slot = &mut self.inside[usize::from(parity & 1)];
        *slot = slot.saturating_sub(1);
        self.reclaim(free);
    }

    /// Whether any thread is inside.
    pub fn anyone_inside(&self) -> bool {
        self.inside != [0, 0]
    }

    /// `item` can no longer be found by a thread that goes inside from
    /// now on: freed (`free`) now if no thread is inside, else kept until
    /// every thread inside now has left. Err: no memory to keep it (the
    /// caller must not free it either).
    pub fn retire(&mut self, item: T, mut free: impl FnMut(T)) -> Result<(), T> {
        if !self.anyone_inside() {
            free(item);
            return Ok(());
        }
        let epoch = self.epoch;
        if self.retired.try_reserve(1).is_err() {
            return Err(item);
        }
        // Reserved above: cannot fail.
        let _ = self.retired.try_push((epoch, item));
        Ok(())
    }

    /// Items retired and not freed yet.
    pub fn held(&self) -> usize {
        self.retired.len()
    }

    /// Moves the epoch on as far as the threads inside allow (at most
    /// twice: past that nothing more becomes free), then frees what was
    /// retired two epochs ago or earlier.
    fn reclaim(&mut self, mut free: impl FnMut(T)) {
        if self.retired.is_empty() {
            return;
        }
        for _ in 0..2 {
            if self.inside[((self.epoch + 1) & 1) as usize] != 0 {
                break;
            }
            self.epoch += 1;
        }
        let epoch = self.epoch;
        let ready = self.retired.partition_point(|&(e, _)| e + 2 <= epoch);
        for (_, item) in self.retired.drain(..ready) {
            free(item);
        }
    }
}

impl<T> Default for Epochs<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// The system's: every interpreted thread of every process (a frame
/// freed by one process's unmap can be reached only by that process's
/// threads, but one list keeps the bookkeeping out of the spaces and the
/// sections, whose frames are freed after the views that mapped them).
static EPOCHS: IrqMutex<Epochs<Frame>> = IrqMutex::new(Epochs::new());
/// Threads inside the interpreter (the lock-free test of `free_user_frame`).
static INSIDE: AtomicU64 = AtomicU64::new(0);
/// Frames whose free waited for interpreted threads, since boot.
static DEFERRED: AtomicU64 = AtomicU64::new(0);
/// Frames kept for good: no memory to record their deferred free.
static KEPT: AtomicU64 = AtomicU64::new(0);

/// The calling thread goes into the interpreter: the parity to give back
/// to `leave`. Before the interpreter's first access of the call.
pub fn enter() -> u8 {
    INSIDE.fetch_add(1, Ordering::SeqCst);
    fence(Ordering::SeqCst);
    EPOCHS.lock().enter()
}

/// The calling thread, counted in `parity`, is out of the interpreter:
/// after its last access of the call. Frees what no thread can reach now.
pub fn leave(parity: u8) {
    EPOCHS.lock().leave(parity, |f| {
        let _ = super::free_frame(f);
    });
    INSIDE.fetch_sub(1, Ordering::Release);
}

/// Frees `frame`, which a user space mapped and no longer does (the
/// unmap and the move of the space's generation done): at once when no
/// thread is inside the interpreter, else once each of those inside has
/// left (see the module). Without the memory to record that, the frame is
/// kept for good (counted, a warning the first time) rather than freed
/// while an access may still land in it.
pub fn free_user_frame(frame: Frame) {
    fence(Ordering::SeqCst);
    if INSIDE.load(Ordering::SeqCst) == 0 {
        let _ = super::free_frame(frame);
        return;
    }
    let mut deferred = false;
    let kept = EPOCHS
        .lock()
        .retire(frame, |f| {
            let _ = super::free_frame(f);
        })
        .is_err();
    if !kept {
        deferred = true;
    }
    if kept && KEPT.fetch_add(1, Ordering::Relaxed) == 0 {
        crate::warn!(
            "mm: frame {:#x} kept for good: no memory to defer its free until no interpreted \
             thread can reach it",
            frame.start()
        );
    }
    if deferred {
        DEFERRED.fetch_add(1, Ordering::Relaxed);
    }
}

/// (frames whose free was deferred since boot, frames waiting now,
/// frames kept for good for want of memory), for the interpreter's report.
pub fn stats() -> (u64, u64, u64) {
    let held = EPOCHS.try_lock_untracked().map_or(0, |e| e.held() as u64);
    (DEFERRED.load(Ordering::Relaxed), held, KEPT.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::Epochs;
    use alloc::vec::Vec;

    fn freed_by(e: &mut Epochs<u32>, f: impl FnOnce(&mut Epochs<u32>, &mut Vec<u32>)) -> Vec<u32> {
        let mut out = Vec::new();
        f(e, &mut out);
        out
    }

    #[test]
    fn nobody_inside_frees_at_once() {
        let mut e = Epochs::new();
        let got = freed_by(&mut e, |e, out| e.retire(7, |x| out.push(x)).unwrap());
        assert_eq!(got, [7]);
        assert_eq!(e.held(), 0);
    }

    #[test]
    fn a_thread_inside_keeps_what_was_retired_until_it_leaves() {
        let mut e = Epochs::new();
        let a = e.enter();
        let got = freed_by(&mut e, |e, out| e.retire(1, |x| out.push(x)).unwrap());
        assert!(got.is_empty(), "freed while a thread that may reach it is inside");
        assert_eq!(e.held(), 1);
        let got = freed_by(&mut e, |e, out| e.leave(a, |x| out.push(x)));
        assert_eq!(got, [1]);
        assert_eq!(e.held(), 0);
    }

    #[test]
    fn every_thread_of_the_retirements_epoch_holds_it() {
        // One thread inside since before the retirement, another entered
        // after it in the same epoch (the epoch moves only as threads
        // leave): the frame waits for both, the first one's leaving does
        // not free it, the second one's does.
        let mut e = Epochs::new();
        let old = e.enter();
        let _ = freed_by(&mut e, |e, out| e.retire(1, |x| out.push(x)).unwrap());
        let young = e.enter();
        let got = freed_by(&mut e, |e, out| e.leave(old, |x| out.push(x)));
        assert!(got.is_empty(), "freed while a thread that entered before it is inside");
        let got = freed_by(&mut e, |e, out| e.leave(young, |x| out.push(x)));
        assert_eq!(got, [1]);
    }

    #[test]
    fn a_thread_that_never_leaves_holds_only_what_was_retired_while_it_was_inside() {
        // A spinner inside, and another thread going in and out: frames
        // retired while the spinner is inside wait for it, as they must.
        let mut e = Epochs::new();
        let spinner = e.enter();
        let mut freed = Vec::new();
        for k in 0..10u32 {
            let t = e.enter();
            e.retire(k, |x| freed.push(x)).unwrap();
            e.leave(t, |x| freed.push(x));
        }
        assert!(freed.is_empty(), "freed {freed:?} while the spinner may reach them");
        e.leave(spinner, |x| freed.push(x));
        assert_eq!(freed, (0..10).collect::<Vec<_>>());
    }

    #[test]
    fn threads_going_in_and_out_free_each_frame_two_epochs_on() {
        // Two threads alternating: each frame retired while one is inside
        // is freed once both have been out since.
        let mut e = Epochs::new();
        let mut freed = Vec::new();
        let mut a = e.enter();
        for k in 0..100u32 {
            let b = e.enter();
            e.retire(k, |x| freed.push(x)).unwrap();
            e.leave(a, |x| freed.push(x));
            a = b;
            assert!(!freed.contains(&k), "frame {k} freed while thread b, inside, may reach it");
        }
        e.leave(a, |x| freed.push(x));
        assert_eq!(freed, (0..100).collect::<Vec<_>>());
        assert_eq!(e.held(), 0);
    }
}
