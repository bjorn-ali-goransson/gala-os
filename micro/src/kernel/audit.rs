//! Whether the kernel's tables agree with each other, asserted at a
//! program's end in debug builds: what a leak or a double release would
//! leave behind.

use super::*;
use crate::mem::Use;

impl<P: Platform> Kernel<'_, P> {
    pub(super) fn audit(&self) {
        for (i, o) in self.objects.iter().enumerate() {
            let is = |&&n: &&u8| usize::from(n) == i;
            let handles = self.handles.iter().flatten().filter(|h| is(&&h.object)).count();
            let threads = self.threads.iter().flatten().filter(|t| is(&&t.object)).count();
            let waits = self.threads.iter().flatten().filter_map(|t| t.wait.as_ref());
            let waits: usize = waits.map(|w| w.objects[..w.count].iter().filter(is).count()).sum();
            assert_eq!(usize::from(o.refs), handles + threads + waits, "references of object {i}");
        }
        let sections = |store: u8, image: bool| {
            let of = |o: &&Object| match o.body {
                Body::Section(s) => s.store == store && (s.hold() == Use::Image) == image,
                _ => false,
            };
            self.objects.iter().filter(of).count()
        };
        // The program's own file, the first one, is held for as long as it runs.
        let mounted = self.files.nodes.iter().any(|n| n.store == 0);
        self.space.audit(|store| {
            [sections(store, false), sections(store, true) + usize::from(store == 0 && mounted)]
        });
        self.files.audit(|open| {
            self.objects.iter().any(|o| matches!(o.body, Body::File(f) if f == open))
        });
    }
}
