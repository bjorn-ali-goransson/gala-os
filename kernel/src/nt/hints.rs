//! What a program tells Windows' memory manager and scheduler about its
//! processes and threads: a memory priority, and what may be throttled to
//! save power (Set- and GetProcessInformation, Set- and
//! GetThreadInformation). gala acts on neither; they are kept and told
//! back by Windows' rules (`mitigation_test`). A kernel handover starts
//! them afresh.

use super::status::NtStatus;
use core::sync::atomic::{AtomicU32, Ordering};

/// MEMORY_PRIORITY_NORMAL, the highest of the five.
pub const MEMORY_PRIORITY_NORMAL: u32 = 5;

pub struct Hints {
    memory_priority: AtomicU32,
    /// PROCESS_POWER_THROTTLING_STATE's (or THREAD_...'s) StateMask, its
    /// ControlMask in the high half.
    throttling: AtomicU32,
}

impl Hints {
    pub const fn new(memory_priority: u32) -> Self {
        Self { memory_priority: AtomicU32::new(memory_priority), throttling: AtomicU32::new(0) }
    }

    pub fn memory_priority(&self) -> u32 {
        self.memory_priority.load(Ordering::Relaxed)
    }

    pub fn set_memory_priority(&self, priority: u32) -> Result<(), NtStatus> {
        if !(1..=MEMORY_PRIORITY_NORMAL).contains(&priority) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        self.memory_priority.store(priority, Ordering::Relaxed);
        Ok(())
    }

    /// { Version, ControlMask, StateMask }: of what the program decides
    /// (the control mask), what may be throttled.
    pub fn throttling(&self) -> [u32; 3] {
        let v = self.throttling.load(Ordering::Relaxed);
        [1, v >> 16, v & 0xffff]
    }

    /// `known` are the bits there are.
    pub fn set_throttling(&self, control: u32, state: u32, known: u32) -> Result<(), NtStatus> {
        if control & !known != 0 || state & !control != 0 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        self.throttling.store(control << 16 | state, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_refused_changes_nothing() {
        let h = Hints::new(MEMORY_PRIORITY_NORMAL);
        assert_eq!(h.set_memory_priority(2), Ok(()));
        for bad in [0, 6, u32::MAX] {
            assert_eq!(h.set_memory_priority(bad), Err(NtStatus::INVALID_PARAMETER));
        }
        assert_eq!(h.memory_priority(), 2);
        assert_eq!(h.throttling(), [1, 0, 0]);
        assert_eq!(h.set_throttling(5, 4, 7), Ok(()));
        // A bit there is not, and one the program does not decide.
        assert_eq!(h.set_throttling(8, 0, 7), Err(NtStatus::INVALID_PARAMETER));
        assert_eq!(h.set_throttling(2, 1, 7), Err(NtStatus::INVALID_PARAMETER));
        assert_eq!(h.throttling(), [1, 5, 4]);
    }
}
