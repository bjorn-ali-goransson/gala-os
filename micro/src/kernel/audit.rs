//! `Kernel::consistent`'s part on files, sections and views: what a leak or
//! a double release would leave behind.

use super::*;
use crate::mem::Use;

impl<P: Platform> Kernel<'_, P> {
    pub(super) fn stores_consistent(&self) -> Result<(), &'static str> {
        let count =
            |is: &dyn Fn(&Body) -> bool| self.objects.iter().filter(|o| is(&o.body)).count();
        let sections = |store: u8, image: bool| {
            count(&|b| match b {
                Body::Section(s) => s.store == store && (s.hold() == Use::Image) == image,
                _ => false,
            })
        };
        self.space.holds_consistent(|store| {
            let running = usize::from(store == file::PROGRAM);
            [sections(store, false), sections(store, true) + running]
        })?;
        self.files.consistent(|open| count(&|b| matches!(b, Body::File(f) if *f == open)))
    }
}
