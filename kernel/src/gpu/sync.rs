//! Fences and sync objects (DRM's drm_syncobj, as drm.h's SYNCOBJ_*
//! ioctls describe them to user space).
//!
//! A **fence** is one submission's completion: signalled once, never
//! unsignalled. The sim backend signals a submission's fence as it
//! accepts it; the real backend signals it from the ring's end-of-pipe
//! interrupt. A **sync object** holds a fence (binary use) or a timeline
//! of (point, fence) pairs, points rising (timeline use; the binary
//! fence is then the latest point's). What waits ask:
//! - binary: the object has a fence and it is signalled; with no fence
//!   at all it is EINVAL unless WAIT_FOR_SUBMIT (then it waits for one);
//! - timeline point p: a point >= p exists (else as "no fence") and
//!   every point <= p is signalled; point 0 is the binary wait;
//! - WAIT_AVAILABLE: a fence exists for the point, signalled or not.
//!
//! The decisions are here, without blocking (`Wait::check`): the front
//! end blocks on the device's waiters until a change makes a check true
//! (`lx::drm`), so this module is host-tested as it is.

use crate::lx::errno::{EINVAL, ENOENT, ENOMEM};
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

pub struct Fence {
    signalled: AtomicBool,
    /// The submission it ends: (context, ring, sequence number), or 0s
    /// for a fence made signalled (SYNCOBJ_SIGNAL, CREATE_SIGNALED).
    pub seq: u64,
}

impl Fence {
    pub fn new(seq: u64, signalled: bool) -> Result<KArc<Fence>, u16> {
        KArc::try_new(Fence { signalled: AtomicBool::new(signalled), seq }).map_err(|_| ENOMEM)
    }

    pub fn signalled(&self) -> bool {
        self.signalled.load(Ordering::Acquire)
    }

    pub fn signal(&self) {
        self.signalled.store(true, Ordering::Release);
    }
}

#[derive(Default)]
struct State {
    /// The binary fence (and the latest point's, on a timeline).
    fence: Option<KArc<Fence>>,
    /// The timeline, points rising.
    points: Vec<(u64, KArc<Fence>)>,
}

#[derive(Default)]
pub struct Syncobj {
    state: IrqMutex<State>,
}

impl Syncobj {
    pub fn new(signalled: bool) -> Result<KArc<Syncobj>, u16> {
        let s = KArc::try_new(Syncobj::default()).map_err(|_| ENOMEM)?;
        if signalled {
            s.replace(Some(Fence::new(0, true)?));
        }
        Ok(s)
    }

    /// Puts `fence` in (None: SYNCOBJ_RESET), dropping its timeline.
    pub fn replace(&self, fence: Option<KArc<Fence>>) {
        let mut s = self.state.lock();
        s.fence = fence;
        s.points.clear();
    }

    /// Adds `fence` at timeline point `point` (0: replaces the binary
    /// fence). A point at or below the latest is refused as Linux warns
    /// on it ("unordered point"): gala keeps the timeline rising and
    /// answers EINVAL.
    pub fn add_point(&self, point: u64, fence: KArc<Fence>) -> Result<(), u16> {
        if point == 0 {
            self.replace(Some(fence));
            return Ok(());
        }
        let mut s = self.state.lock();
        if s.points.last().is_some_and(|(p, _)| *p >= point) {
            return Err(EINVAL);
        }
        s.points.try_push((point, fence.clone())).map_err(|_| ENOMEM)?;
        s.fence = Some(fence);
        Ok(())
    }

    /// The fence at `point` (0: the binary one): for a timeline the
    /// first point at or above it. None: nothing submitted for it yet.
    pub fn fence_at(&self, point: u64) -> Option<KArc<Fence>> {
        let s = self.state.lock();
        if point == 0 {
            return s.fence.clone();
        }
        s.points.iter().find(|(p, _)| *p >= point).map(|(_, f)| f.clone())
    }

    /// Whether `point` is reached: Some(true) signalled, Some(false)
    /// submitted and not yet, None nothing for it. `available` asks only
    /// whether a fence exists.
    pub fn reached(&self, point: u64, available: bool) -> Option<bool> {
        let s = self.state.lock();
        if point == 0 || s.points.is_empty() {
            let f = s.fence.as_ref()?;
            return Some(available || f.signalled());
        }
        s.points.iter().find(|(p, _)| *p >= point)?;
        if available {
            return Some(true);
        }
        Some(
            s.points.iter().take_while(|(p, _)| *p <= point).all(|(_, f)| f.signalled())
                && s.points.iter().find(|(p, _)| *p >= point).is_some_and(|(_, f)| f.signalled()),
        )
    }

    /// SYNCOBJ_QUERY: the highest point every point up to which is
    /// signalled (LAST_SUBMITTED: the highest point submitted). A binary
    /// object answers 0.
    pub fn payload(&self, last_submitted: bool) -> u64 {
        let s = self.state.lock();
        if last_submitted {
            return s.points.last().map_or(0, |(p, _)| *p);
        }
        let mut done = 0;
        for (p, f) in s.points.iter() {
            if !f.signalled() {
                break;
            }
            done = *p;
        }
        done
    }

    /// Timeline points held (the state dump).
    pub fn points(&self) -> usize {
        self.state.lock().points.len()
    }
}

/// One SYNCOBJ_EVENTFD registration: `target` (an eventfd, or an NT
/// event on `\Device\Gpu0`) is notified once, when `point` of `obj` is
/// signalled (or, `available`, has a fence), and the registration ends.
/// It does not keep its object alive for its own sake: once nothing but
/// the registration holds the object (its handles and fds closed), no
/// signal can reach it any more and the registration is dropped
/// (`Fate::Orphaned`). The device keeps the list and looks at it after
/// every change (`Device::changed`).
pub struct Watch<T> {
    pub obj: KArc<Syncobj>,
    pub point: u64,
    pub available: bool,
    pub target: T,
    /// The registering process (`gala gpu`, the log).
    pub pid: u64,
}

/// What becomes of a registration at a look.
#[derive(Debug, PartialEq, Eq)]
pub enum Fate {
    /// Its point is reached: notify the target, end the registration.
    Due,
    /// Only the registration holds its object: end it, unnotified.
    Orphaned,
    Waiting,
}

impl<T> Watch<T> {
    pub fn fate(&self) -> Fate {
        if self.obj.reached(self.point, self.available) == Some(true) {
            Fate::Due
        } else if KArc::strong_count(&self.obj) == 1 {
            Fate::Orphaned
        } else {
            Fate::Waiting
        }
    }
}

/// Looks at every registration of `list`: the due ones are given to
/// `fire` and removed, the orphaned ones to `drop_one` and removed, the
/// rest kept in order.
pub fn sweep<T>(
    list: &mut Vec<Watch<T>>,
    mut fire: impl FnMut(&Watch<T>),
    mut drop_one: impl FnMut(&Watch<T>),
) {
    list.retain(|w| match w.fate() {
        Fate::Due => {
            fire(w);
            false
        }
        Fate::Orphaned => {
            drop_one(w);
            false
        }
        Fate::Waiting => true,
    });
}

/// One SYNCOBJ_WAIT or SYNCOBJ_TIMELINE_WAIT, its objects looked up.
pub struct Wait<'a> {
    pub objects: &'a [(KArc<Syncobj>, u64)],
    pub all: bool,
    pub for_submit: bool,
    pub available: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Satisfied: the first object found signalled (any-wait), or 0.
    Done(u32),
    /// Not yet: block until a change and check again (or ETIME at the
    /// timeout).
    Pending,
}

impl Wait<'_> {
    pub fn check(&self) -> Result<Outcome, u16> {
        let mut first = None;
        let mut pending = false;
        for (i, (obj, point)) in self.objects.iter().enumerate() {
            match obj.reached(*point, self.available) {
                Some(true) => {
                    first.get_or_insert(i as u32);
                    if !self.all {
                        return Ok(Outcome::Done(i as u32));
                    }
                }
                Some(false) => pending = true,
                // Nothing submitted: EINVAL without WAIT_FOR_SUBMIT
                // (drm_syncobj_array_wait_timeout's -EINVAL).
                None if self.for_submit => pending = true,
                None => return Err(EINVAL),
            }
        }
        if self.all && !pending {
            return Ok(Outcome::Done(first.unwrap_or(0)));
        }
        Ok(Outcome::Pending)
    }
}

/// The objects of a handle list, or ENOENT for one that is not this
/// open's (drm_syncobj_array_find).
pub fn find_all(
    handles: &[u32],
    points: &[u64],
    lookup: impl Fn(u32) -> Option<KArc<Syncobj>>,
) -> Result<Vec<(KArc<Syncobj>, u64)>, u16> {
    let mut out = Vec::new();
    out.try_reserve(handles.len()).map_err(|_| ENOMEM)?;
    for (i, h) in handles.iter().enumerate() {
        let obj = lookup(*h).ok_or(ENOENT)?;
        let _ = out.try_push((obj, points.get(i).copied().unwrap_or(0)));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait<'a>(objects: &'a [(KArc<Syncobj>, u64)], all: bool, for_submit: bool) -> Wait<'a> {
        Wait { objects, all, for_submit, available: false }
    }

    #[test]
    fn binary_waits() {
        let empty = Syncobj::new(false).unwrap();
        let done = Syncobj::new(true).unwrap();
        let objs = [(empty.clone(), 0), (done.clone(), 0)];
        // An object with no fence: EINVAL, or pending with WAIT_FOR_SUBMIT.
        assert_eq!(wait(&objs, true, false).check(), Err(EINVAL));
        assert_eq!(wait(&objs, true, true).check(), Ok(Outcome::Pending));
        // Any: the signalled one, by index, when looked at first.
        assert_eq!(wait(&objs[1..], false, false).check(), Ok(Outcome::Done(0)));
        assert_eq!(wait(&objs, false, true).check(), Ok(Outcome::Done(1)));
        let f = Fence::new(1, false).unwrap();
        empty.replace(Some(f.clone()));
        assert_eq!(wait(&objs, true, false).check(), Ok(Outcome::Pending));
        assert_eq!(
            Wait { objects: &objs, all: true, for_submit: false, available: true }.check(),
            Ok(Outcome::Done(0))
        );
        f.signal();
        assert_eq!(wait(&objs, true, false).check(), Ok(Outcome::Done(0)));
        empty.replace(None);
        assert_eq!(wait(&objs, true, false).check(), Err(EINVAL));
    }

    #[test]
    fn timelines() {
        let t = Syncobj::new(false).unwrap();
        let f1 = Fence::new(1, true).unwrap();
        let f3 = Fence::new(2, false).unwrap();
        t.add_point(1, f1).unwrap();
        t.add_point(3, f3.clone()).unwrap();
        assert_eq!(t.add_point(2, Fence::new(3, true).unwrap()), Err(EINVAL));
        assert_eq!(t.payload(false), 1);
        assert_eq!(t.payload(true), 3);
        assert_eq!(t.reached(1, false), Some(true));
        // Point 2 is covered by point 3, not yet signalled.
        assert_eq!(t.reached(2, false), Some(false));
        assert_eq!(t.reached(4, false), None);
        assert_eq!(t.reached(2, true), Some(true));
        f3.signal();
        assert_eq!(t.reached(3, false), Some(true));
        assert_eq!(t.payload(false), 3);
        assert!(t.fence_at(2).is_some_and(|f| f.seq == 2));
        t.replace(None);
        assert_eq!(t.payload(false), 0);
        let h = [1u32, 2];
        let found = find_all(&h, &[], |x| (x == 1).then(|| t.clone()));
        assert!(matches!(found, Err(ENOENT)));
    }

    #[test]
    fn eventfd_watches_fire_once_and_go_with_their_object() {
        let t = Syncobj::new(false).unwrap();
        let b = Syncobj::new(false).unwrap();
        let gone = Syncobj::new(false).unwrap();
        let w = |obj: &KArc<Syncobj>, point, available, target| Watch {
            obj: obj.clone(),
            point,
            available,
            target,
            pid: 1,
        };
        let mut list = Vec::new();
        list.try_push(w(&t, 2, false, 1u32)).unwrap();
        list.try_push(w(&t, 3, true, 2)).unwrap();
        list.try_push(w(&b, 0, false, 3)).unwrap();
        list.try_push(w(&gone, 0, false, 4)).unwrap();
        // What a look fired and dropped, by target.
        let look = |list: &mut Vec<Watch<u32>>| {
            let (mut fired, mut dropped) = (Vec::new(), Vec::new());
            sweep(
                list,
                |w| fired.try_push(w.target).unwrap(),
                |w| dropped.try_push(w.target).unwrap(),
            );
            (fired, dropped)
        };
        // Nothing yet; the object no handle holds any more is dropped.
        drop(gone);
        let (fired, dropped) = look(&mut list);
        assert_eq!((&fired[..], &dropped[..]), (&[][..], &[4][..]));
        // Point 1 is not point 2; point 2 is.
        t.add_point(1, Fence::new(0, true).unwrap()).unwrap();
        assert!(look(&mut list).0.is_empty());
        t.add_point(2, Fence::new(0, true).unwrap()).unwrap();
        assert_eq!(&look(&mut list).0[..], &[1]);
        // WAIT_AVAILABLE: a fence for point 3, signalled or not.
        let f = Fence::new(0, false).unwrap();
        t.add_point(3, f.clone()).unwrap();
        assert_eq!(&look(&mut list).0[..], &[2]);
        // A binary object: its fence put in unsignalled, then signalled.
        b.replace(Some(f.clone()));
        assert!(look(&mut list).0.is_empty());
        f.signal();
        assert_eq!(&look(&mut list).0[..], &[3]);
        // Each fired once: nothing is left.
        assert!(list.is_empty());
    }
}
