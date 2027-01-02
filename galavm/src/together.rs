//! The parts of a picture coded at the same time, by as many threads as
//! there is work for.

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// Pixels worth a thread of their own: fewer are coded in the time it
/// takes to start one.
const WORTH: u64 = 40_000;

/// `work` done on every part, in the parts' order; `pixels`: of all of them.
pub fn each<T: Sync, R: Send>(parts: &[T], pixels: u64, work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get() / 2).clamp(1, 6);
    let threads = cores.min(1 + (pixels / WORTH) as usize).min(parts.len().max(1));
    let next = AtomicUsize::new(0);
    let some = || {
        let mut done = Vec::new();
        loop {
            let n = next.fetch_add(1, Relaxed);
            let Some(part) = parts.get(n) else { return done };
            done.push((n, work(part)));
        }
    };
    let mut all = std::thread::scope(|s| {
        let others: Vec<_> = (1..threads).map(|_| s.spawn(some)).collect();
        let mut all = some();
        for o in others {
            all.extend(o.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
        }
        all
    });
    all.sort_unstable_by_key(|(n, _)| *n);
    all.into_iter().map(|(_, r)| r).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_part_once_and_in_order() {
        let parts: Vec<u32> = (0..1000).collect();
        for pixels in [0, 1 << 20] {
            assert_eq!(
                super::each(&parts, pixels, |n| n * 2),
                Vec::from_iter((0..1000).map(|n| n * 2))
            );
        }
        assert!(super::each(&[0; 0], 1 << 20, |n| *n).is_empty());
    }
}
