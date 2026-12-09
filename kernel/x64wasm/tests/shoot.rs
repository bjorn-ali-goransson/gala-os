//! `x64wasm::shoot`: after `wait_out` returns, no thread is still inside
//! translated code it entered with the generation of before. Threads
//! play translated code (enter, read the generation, work, leave), a
//! changer moves the generation and waits; a thread that finds, still
//! inside, that a wait for a newer generation has ended counts a
//! violation (a store through a stale TLB entry, in the kernel).

// A host test: std's allocation is fine here.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

use x64wasm::shoot::{Mark, wait_out};

static GEN: AtomicU64 = AtomicU64::new(0);
/// The newest generation whose wait has ended.
static DONE: AtomicU64 = AtomicU64::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
static VIOLATIONS: AtomicU64 = AtomicU64::new(0);
static ENTRIES: AtomicU64 = AtomicU64::new(0);

const SPACE: usize = 0x1000;
const OTHER: usize = 0x2000;

#[test]
fn no_thread_runs_on_after_the_wait() {
    const THREADS: usize = 2;
    let marks: &'static [Mark] = Box::leak((0..THREADS + 1).map(|_| Mark::new()).collect());
    let workers: Vec<_> = (0..THREADS + 1)
        .map(|k| {
            let m = &marks[k];
            // The last thread runs in another space: never waited for.
            let space = if k == THREADS { OTHER } else { SPACE };
            thread::spawn(move || {
                while !STOP.load(Ordering::Relaxed) {
                    m.enter(space);
                    let g = GEN.load(Ordering::SeqCst);
                    // A block: some work, then (still inside) the check
                    // the kernel's stale store would fail.
                    for _ in 0..200 {
                        std::hint::spin_loop();
                    }
                    if space == SPACE && DONE.load(Ordering::SeqCst) > g {
                        VIOLATIONS.fetch_add(1, Ordering::Relaxed);
                    }
                    m.leave();
                    ENTRIES.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    let mut waited = 0;
    // Until the threads have been inside often and waited for often (a
    // count, not a time: a fast build runs the changer's loop before the
    // threads are started).
    while ENTRIES.load(Ordering::Relaxed) < 20_000 || waited < 2_000 {
        let g = GEN.fetch_add(1, Ordering::SeqCst) + 1;
        waited += wait_out(SPACE, marks.iter(), |k| panic!("thread {k} never left"));
        DONE.store(g, Ordering::SeqCst);
    }
    STOP.store(true, Ordering::Relaxed);
    for w in workers {
        w.join().unwrap();
    }
    assert_eq!(VIOLATIONS.load(Ordering::Relaxed), 0, "a thread ran on after the wait");
}

#[test]
fn a_thread_outside_or_elsewhere_is_not_waited_for() {
    let m = Mark::new();
    assert_eq!(wait_out(SPACE, [&m], |_| unreachable!()), 0);
    m.enter(OTHER);
    assert_eq!(wait_out(SPACE, [&m], |_| unreachable!()), 0);
    m.leave();
    m.enter(SPACE);
    assert_eq!(m.inside(SPACE), Some(3));
    m.leave();
    assert_eq!(wait_out(SPACE, [&m], |_| unreachable!()), 0);
}
