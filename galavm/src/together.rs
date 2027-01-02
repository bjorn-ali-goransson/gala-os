//! The parts of a picture coded at the same time, by as many threads as
//! there is work for, and handed on in order while later ones are still
//! being coded: what is first on the screen waits for no other part.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc;

/// Pixels worth a thread of their own: fewer are coded in the time it
/// takes to start one.
const WORTH: u64 = 40_000;

/// `work` done on every part, and its result given to `take` on this
/// thread, in the parts' order, as soon as it and those before it are
/// there; `pixels`: of all of them. `take`'s first error ends it.
pub fn each<T: Sync, R: Send, E>(
    parts: &[T],
    pixels: u64,
    work: impl Fn(&T) -> R + Sync,
    mut take: impl FnMut(R) -> Result<(), E>,
) -> Result<(), E> {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get() / 2).clamp(1, 6);
    let threads = cores.min(1 + (pixels / WORTH) as usize).min(parts.len().max(1));
    let next = AtomicUsize::new(0);
    let one = || {
        let n = next.fetch_add(1, Relaxed);
        parts.get(n).map(|part| (n, work(part)))
    };
    let (tell, done) = mpsc::channel();
    std::thread::scope(|s| {
        for _ in 1..threads {
            let tell = tell.clone();
            s.spawn(move || {
                while let Some(r) = one() {
                    if tell.send(r).is_err() {
                        break;
                    }
                }
            });
        }
        // Once the others have ended, `done` says so.
        drop(tell);
        let (mut early, mut now) = (BTreeMap::new(), 0);
        while now < parts.len() {
            early.extend(done.try_iter());
            if let Some(r) = early.remove(&now) {
                now += 1;
                if let Err(e) = take(r) {
                    // No part is begun any more.
                    next.store(parts.len(), Relaxed);
                    return Err(e);
                }
            } else if let Some((n, r)) = one() {
                early.insert(n, r);
            } else if let Ok((n, r)) = done.recv() {
                early.insert(n, r);
            } else {
                // A thread panicked: the scope passes that on.
                break;
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use std::time::Duration;

    #[test]
    fn every_part_once_and_in_order() {
        let parts: Vec<u32> = (0..1000).collect();
        for pixels in [0, 1 << 20] {
            let mut all = Vec::new();
            let Ok(()) = each(
                &parts,
                pixels,
                |n| n * 2,
                |r| {
                    all.push(r);
                    Ok::<_, Infallible>(())
                },
            );
            assert_eq!(all, Vec::from_iter((0..1000).map(|n| n * 2)));
        }
        let Ok(()) = each(&[0; 0], 1 << 20, |n| *n, |_| -> Result<(), Infallible> { panic!() });
    }

    /// The first part is handed on while later ones are still to be coded,
    /// and nobody codes on for a line that broke.
    #[test]
    fn the_first_does_not_wait_for_the_last() {
        for pixels in [0, 1 << 20] {
            let coded = AtomicUsize::new(0);
            let slow = |_: &u32| {
                std::thread::sleep(Duration::from_micros(200));
                coded.fetch_add(1, Relaxed);
            };
            let mut at_first = None;
            let broke = each(&[0; 400], pixels, slow, |()| {
                at_first.get_or_insert(coded.load(Relaxed));
                if coded.load(Relaxed) > 100 { Err("broke") } else { Ok(()) }
            });
            assert!(at_first.unwrap() < 100, "{at_first:?} were coded before the first was taken");
            assert_eq!(broke, Err("broke"));
            assert!(coded.load(Relaxed) < 200);
        }
    }
}
