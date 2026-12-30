//! A thread's processor time and how it divides between its program and
//! the kernel (`Split`), and what is said of it to whoever asks (`Times`).
//!
//! The scheduler adds up how long a thread has run (`Thread::run_ns`, turn
//! by turn). The division is the thread's own doing: its system calls and
//! page faults say when they begin and end (`sched::enter_kernel`,
//! `leave_kernel`), which costs a store at each, and no lock.

use core::sync::atomic::{AtomicU64, Ordering};

/// What of a thread's time is the kernel's, in one word. While the thread
/// is in the kernel its program's time stands still; while it is in its
/// program the kernel's does. The word holds the one that stands still,
/// and the other is the rest of what the thread has run: so a reader needs
/// nothing but the word and that time, whatever the thread is doing.
pub(super) struct Split(AtomicU64);

/// The word holds the program's time: the thread is in the kernel.
const IN_KERNEL: u64 = 1 << 63;

impl Split {
    pub(super) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// The thread, which has run for `ran`, goes into the kernel. Only the
    /// thread itself calls this and `leave`; one that is in the kernel
    /// already (a Linux call made again) stays there.
    #[inline]
    pub(super) fn enter(&self, ran: u64) {
        let word = self.0.load(Ordering::Relaxed);
        if word & IN_KERNEL == 0 {
            self.0.store(ran.saturating_sub(word) | IN_KERNEL, Ordering::Relaxed);
        }
    }

    /// It goes back to its program.
    #[inline]
    pub(super) fn leave(&self, ran: u64) {
        let word = self.0.load(Ordering::Relaxed);
        if word & IN_KERNEL != 0 {
            self.0.store(ran.saturating_sub(word & !IN_KERNEL), Ordering::Relaxed);
        }
    }

    /// The kernel's part of the `ran` it has run.
    pub(super) fn kernel(&self, ran: u64) -> u64 {
        let word = self.0.load(Ordering::Relaxed);
        if word & IN_KERNEL == 0 { word.min(ran) } else { ran.saturating_sub(word & !IN_KERNEL) }
    }
}

/// Processor time in nanoseconds, divided.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Times {
    /// In system calls and page faults (a kernel thread's: all of it).
    pub kernel: u64,
    /// In its program.
    pub user: u64,
}

impl Times {
    pub fn total(self) -> u64 {
        self.kernel + self.user
    }

    pub fn plus(self, more: Times) -> Times {
        Times { kernel: self.kernel + more.kernel, user: self.user + more.user }
    }

    /// The times of a thread that has run for `ran`, `kernel` of it in the
    /// kernel, of which `self` was said before. Neither ever goes back: a
    /// thread taken off its processor just as it crosses is found on
    /// either side of the line, some nanoseconds apart, and two
    /// processors' clocks may differ by as little.
    pub(super) fn next(self, ran: u64, kernel: u64) -> Times {
        let ran = ran.max(self.total());
        let kernel = kernel.clamp(self.kernel, ran - self.user);
        Times { kernel, user: ran - kernel }
    }
}

/// A processor's time in nanoseconds: with nothing to run, and running
/// threads in the kernel and in their programs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Load {
    pub idle: u64,
    pub kernel: u64,
    pub user: u64,
}

impl Load {
    pub fn busy(self) -> u64 {
        self.kernel + self.user
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_time_in_calls_is_the_kernels() {
        let s = Split::new();
        let at = |ran| Times::default().next(ran, s.kernel(ran));
        assert_eq!(at(0), Times { kernel: 0, user: 0 });
        assert_eq!(at(100), Times { kernel: 0, user: 100 });
        s.enter(100);
        // In the call the kernel's part grows, the program's does not.
        assert_eq!(at(100), Times { kernel: 0, user: 100 });
        assert_eq!(at(130), Times { kernel: 30, user: 100 });
        // Entering once more changes nothing.
        s.enter(130);
        assert_eq!(at(150), Times { kernel: 50, user: 100 });
        s.leave(160);
        assert_eq!(at(160), Times { kernel: 60, user: 100 });
        s.leave(170);
        assert_eq!(at(200), Times { kernel: 60, user: 140 });
        s.enter(200);
        s.leave(201);
        assert_eq!(at(300), Times { kernel: 61, user: 239 });
    }

    #[test]
    fn neither_time_goes_back() {
        let said = Times { kernel: 50, user: 100 };
        // A clock that is behind.
        assert_eq!(said.next(140, 45), said);
        // The kernel's part found smaller: what is new is the program's.
        assert_eq!(said.next(160, 45), Times { kernel: 50, user: 110 });
        // The program's part found smaller: what is new is the kernel's.
        assert_eq!(said.next(160, 70), Times { kernel: 60, user: 100 });
        assert_eq!(said.next(200, 60), Times { kernel: 60, user: 140 });
    }
}
