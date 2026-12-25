//! A table of handles, as DRM's per-open idr tables hand them out: the
//! lowest free number from 1 (0 is never a handle: GEM_CLOSE of 0 and a
//! CS without a BO list both mean "none"), bounded so one open cannot
//! grow the kernel's tables without limit. Every allocation is fallible.

use crate::mm::heap::{AllocError, TryVec};
use alloc::vec::Vec;

/// The most entries one table of one open holds (Linux bounds its idr by
/// memory only; gala names a bound, and its refusal is ENOSPC).
pub const MAX_HANDLES: usize = 1 << 20;

pub struct Handles<T> {
    /// Slot `i` is handle `i + 1`.
    slots: Vec<Option<T>>,
    live: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    /// No memory for the table's growth.
    NoMemory,
    /// MAX_HANDLES taken.
    Limit,
}

impl From<AllocError> for Full {
    fn from(_: AllocError) -> Full {
        Full::NoMemory
    }
}

impl<T> Default for Handles<T> {
    fn default() -> Self {
        Handles { slots: Vec::new(), live: 0 }
    }
}

impl<T> Handles<T> {
    /// Puts `value` at the lowest free handle and returns the handle.
    pub fn insert(&mut self, value: T) -> Result<u32, Full> {
        if let Some(i) = self.slots.iter().position(Option::is_none) {
            self.slots[i] = Some(value);
            self.live += 1;
            return Ok(i as u32 + 1);
        }
        if self.slots.len() >= MAX_HANDLES {
            return Err(Full::Limit);
        }
        self.slots.try_push(Some(value))?;
        self.live += 1;
        Ok(self.slots.len() as u32)
    }

    pub fn get(&self, handle: u32) -> Option<&T> {
        let i = (handle as usize).checked_sub(1)?;
        self.slots.get(i)?.as_ref()
    }

    pub fn get_mut(&mut self, handle: u32) -> Option<&mut T> {
        let i = (handle as usize).checked_sub(1)?;
        self.slots.get_mut(i)?.as_mut()
    }

    pub fn remove(&mut self, handle: u32) -> Option<T> {
        let i = (handle as usize).checked_sub(1)?;
        let taken = self.slots.get_mut(i)?.take();
        if taken.is_some() {
            self.live -= 1;
            // Trailing free slots go, so the table shrinks back.
            while matches!(self.slots.last(), Some(None)) {
                self.slots.pop();
            }
        }
        taken
    }

    pub fn len(&self) -> usize {
        self.live
    }

    pub fn is_empty(&self) -> bool {
        self.live == 0
    }

    /// (handle, value) for every entry, lowest handle first.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &T)> {
        self.slots.iter().enumerate().filter_map(|(i, s)| s.as_ref().map(|v| (i as u32 + 1, v)))
    }

    /// Takes every entry out (the open's close).
    pub fn drain(&mut self) -> Vec<T> {
        self.live = 0;
        core::mem::take(&mut self.slots).into_iter().flatten().collect_vec()
    }
}

/// `collect` without its infallible allocation: the items of a vector
/// being taken apart, put in a vector that already has the room (the
/// one they came out of is consumed, so this only ever shrinks).
trait CollectVec<T> {
    fn collect_vec(self) -> Vec<T>;
}

impl<T, I: Iterator<Item = T>> CollectVec<T> for I {
    fn collect_vec(self) -> Vec<T> {
        let mut out = Vec::new();
        for item in self {
            // A failed push drops the item: its own Drop gives back
            // what it held, as the close would.
            let _ = out.try_push(item);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_are_the_lowest_free_from_one() {
        let mut h = Handles::default();
        assert_eq!(h.insert('a'), Ok(1));
        assert_eq!(h.insert('b'), Ok(2));
        assert_eq!(h.insert('c'), Ok(3));
        assert_eq!(h.remove(2), Some('b'));
        assert_eq!(h.get(2), None);
        assert_eq!(h.insert('d'), Ok(2));
        assert_eq!(h.get(0), None);
        assert_eq!(h.remove(0), None);
        assert_eq!(h.remove(9), None);
        assert_eq!(h.len(), 3);
        assert_eq!(h.remove(3), Some('c'));
        assert_eq!(h.insert('e'), Ok(3));
        let all: Vec<u32> = h.iter().map(|(k, _)| k).fold(Vec::new(), |mut v, k| {
            v.try_push(k).unwrap();
            v
        });
        assert_eq!(all, [1, 2, 3]);
        assert_eq!(h.drain().len(), 3);
        assert!(h.is_empty());
        assert_eq!(h.insert('f'), Ok(1));
    }
}
