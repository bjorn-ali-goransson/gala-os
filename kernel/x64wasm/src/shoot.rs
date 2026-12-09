//! The shootdown of translated code (ARCHITECTURE "x86-64 to
//! WebAssembly", "Code that changes"): a change to a mapping (a page
//! guarded for its code, unmapped, protected) moves the space's
//! generation, and translated code compares the generation at each
//! block's entry. A thread already inside a block when it moved runs on
//! with its TLB of before until its next entry: it could store to a page
//! just guarded (after its module was read from it) or to a frame just
//! freed. The changing thread closes that window by waiting, after the
//! generation moved, for every thread that was inside translated code to
//! have left it (each one leaves at its next block's entry, which sees
//! the new generation): `Mark` is a thread's, `wait_out` the wait.
//!
//! The protocol, sequentially consistent on both sides: the thread
//! counts its entry (odd: inside), then a fence, then the block reads the
//! generation; the changer moves the generation, then a fence, then reads
//! each mark. Either the thread's entry is before the changer's read (the
//! changer sees it odd and waits for its exit), or the changer's move is
//! before the thread's read of the generation (the block leaves at its
//! entry, having run nothing).

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};

/// A thread's count of entries into translated code and exits from it
/// (odd while inside), and the space it runs in (the address of the
/// space's generation word; 0: none yet).
#[derive(Default)]
pub struct Mark {
    count: AtomicU64,
    space: AtomicUsize,
}

impl Mark {
    pub const fn new() -> Mark {
        Mark { count: AtomicU64::new(0), space: AtomicUsize::new(0) }
    }

    /// Into translated code, in the space whose generation word is at
    /// `space`: before the block's entry reads the generation.
    pub fn enter(&self, space: usize) {
        self.space.store(space, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
    }

    /// Out of translated code: after the call returned.
    pub fn leave(&self) {
        self.count.fetch_add(1, Ordering::Release);
    }

    /// Whether the thread is inside translated code of `space`: its count
    /// then (odd), to wait on.
    pub fn inside(&self, space: usize) -> Option<u64> {
        let n = self.count.load(Ordering::SeqCst);
        (n & 1 == 1 && self.space.load(Ordering::Relaxed) == space).then_some(n)
    }

    /// Waits until the count is no longer `n` (the thread left);
    /// `slow` is called once if that takes more than `SLOW` spins (a
    /// block runs a few thousand instructions at most: a thread that
    /// does not leave is a bug for the log to name).
    pub fn wait_past(&self, n: u64, slow: &mut impl FnMut()) {
        let mut spins = 0u64;
        while self.count.load(Ordering::Acquire) == n {
            spins += 1;
            if spins == SLOW {
                slow();
            }
            core::hint::spin_loop();
        }
    }
}

/// Spins after which a wait is said to be slow (`Mark::wait_past`).
pub const SLOW: u64 = 1 << 26;

/// After moving the generation of the space at `space`: waits until each
/// of `marks` that was inside its translated code has left it (`slow`
/// called with the mark's index for a wait past `SLOW` spins). Returns
/// how many it waited for.
pub fn wait_out<'a>(
    space: usize,
    marks: impl IntoIterator<Item = &'a Mark>,
    mut slow: impl FnMut(usize),
) -> u32 {
    fence(Ordering::SeqCst);
    let mut waited = 0;
    for (k, m) in marks.into_iter().enumerate() {
        if let Some(n) = m.inside(space) {
            m.wait_past(n, &mut || slow(k));
            waited += 1;
        }
    }
    waited
}
