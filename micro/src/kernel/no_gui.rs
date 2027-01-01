//! `gui` in an image without the feature `graphics`: nothing.

use super::{Kernel, Platform};

impl<P: Platform> Kernel<'_, P> {
    pub(super) fn begin_gui(&mut self) {}

    pub(super) fn end_gui(&mut self) {}

    pub(super) fn watch_close(&mut self, _from: usize) {}

    pub(super) fn look_ahead(&mut self) {}

    pub(super) fn until_closed(&mut self, next: Option<u64>) -> Option<u64> {
        next
    }

    /// The pages of RAM the program holds, and those there are.
    pub(super) fn pages(&self) -> (usize, usize) {
        (self.space.used(), self.space.frames())
    }
}
