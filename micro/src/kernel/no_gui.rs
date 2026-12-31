//! `gui` in an image without the feature `graphics`: nothing.

use super::{Kernel, Platform};

impl<P: Platform> Kernel<'_, P> {
    pub(super) fn end_gui(&mut self) {}

    /// The pages of RAM the program holds, and those there are.
    pub(super) fn pages(&self) -> (usize, usize) {
        (self.space.used(), self.space.frames())
    }
}
