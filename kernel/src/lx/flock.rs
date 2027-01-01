//! flock(2) (user/lx/flock_test is the spec, recorded on Linux): a lock on
//! a whole file, held by an open file description. Descriptors that share
//! one (dup, fork) share its lock; two opens of the same file do not.
//! Programs use it to be the only one: the one instance of a server, the
//! one that talks to a serial line.
//!
//! The locks are advice: they bind only who asks for them, and no read or
//! write looks at them. They are in one table, by what is locked (`What`)
//! and who holds it (`Fd::id`); a description gives its lock back when it
//! goes (`closed`).
//!
//! Limits: a kernel handover does not carry them (a Linux program's open
//! files start again without locks); fcntl's record locks are not these,
//! on Linux as here.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::dispatch::{Call, Result};
use super::errno::{EAGAIN, EBADF, EINVAL, ENOMEM};
use super::file::DeviceKind;
use super::state::{Fd, Object};
use super::wait::{self, WaitQueue};
use crate::mm::heap::TryVec;
use crate::nt::platform;
use crate::sync::IrqMutex;

const SHARED: u64 = 1;
const EXCLUSIVE: u64 = 2;
const NO_WAIT: u64 = 4;
const UNLOCK: u64 = 8;

/// What a lock is on: the same value for every open of the same thing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum What {
    File(crate::fs::ramfs::NodeId),
    Device(DeviceKind),
    Pty(u32, bool),
    Serial(usize),
    /// What only its own descriptors can reach (a pipe by its buffer, which
    /// both ends share; a socket, an eventfd, ... by its description).
    Own(usize),
}

impl What {
    fn of(f: &Fd) -> What {
        match &f.object {
            Object::File(o) => What::File(o.node),
            Object::Device(d) => What::Device(d.kind),
            Object::Pty(e) => What::Pty(e.pty.number, e.master),
            Object::Serial(t) => What::Serial(t.index),
            Object::PipeRead(p) | Object::PipeWrite(p) => {
                What::Own(core::ptr::from_ref(&**p) as usize)
            }
            _ => What::Own(f.id()),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Held {
    what: What,
    by: usize,
    shared: bool,
}

struct Locks {
    held: Vec<Held>,
    waiters: WaitQueue,
}

static LOCKS: IrqMutex<Locks> = IrqMutex::new(Locks::new());

impl Locks {
    const fn new() -> Locks {
        Locks { held: Vec::new(), waiters: WaitQueue::new() }
    }

    /// Gives `by`'s lock back; whoever waits looks again.
    fn release(&mut self, by: usize) {
        let before = self.held.len();
        self.held.retain(|h| h.by != by);
        if self.held.len() != before {
            self.waiters.wake_all();
        }
    }

    /// `by` gets a lock on `what`, if no other holder is in the way:
    /// whether it did. What it held before is given up first, also when
    /// the new lock is refused (flock(2): converting is not atomic).
    fn take(&mut self, what: What, by: usize, shared: bool) -> core::result::Result<bool, u16> {
        if self.held.iter().any(|h| h.by == by && h.shared == shared) {
            return Ok(true);
        }
        self.release(by);
        if self.held.iter().any(|h| h.what == what && !(h.shared && shared)) {
            return Ok(false);
        }
        self.held.try_push(Held { what, by, shared }).map_err(|_| ENOMEM)?;
        Ok(true)
    }
}

/// flock(fd, operation).
pub fn flock(call: &Call<'_>, fd: u64, operation: u64) -> Result {
    let f = call.lx.fd(fd).ok_or(EBADF)?;
    let shared = match u64::from(operation as u32) & !NO_WAIT {
        SHARED => true,
        EXCLUSIVE => false,
        UNLOCK => {
            LOCKS.lock().release(f.id());
            return Ok(0);
        }
        _ => return Err(EINVAL),
    };
    // Opened as a name only (O_PATH): nothing to lock.
    if matches!(&f.object, Object::File(o) if o.path_only) {
        return Err(EBADF);
    }
    let what = What::of(&f);
    // Before the lock: a description that goes looks at it.
    f.locks.store(true, Ordering::Relaxed);
    let me = platform::current();
    loop {
        super::timer::fire(call);
        {
            let mut locks = LOCKS.lock();
            locks.waiters.remove(me);
            if locks.take(what, f.id(), shared)? {
                return Ok(0);
            }
            if operation & NO_WAIT != 0 {
                return Err(EAGAIN);
            }
            locks.waiters.add(me)?;
            wait::prepare(call, None);
        }
        let ended = wait::block(call);
        if let Err(e) = ended {
            LOCKS.lock().waiters.remove(me);
            return Err(e);
        }
    }
}

/// Description `f` goes, and its lock with it.
pub fn closed(f: &Fd) {
    if f.locks.load(Ordering::Relaxed) {
        LOCKS.lock().release(f.id());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_locks_keep_exclusive_ones_out() {
        let (mut l, file, other) = (Locks::new(), What::Own(1), What::Own(2));
        assert_eq!(l.take(file, 10, true), Ok(true));
        assert_eq!(l.take(file, 11, true), Ok(true));
        assert_eq!(l.take(file, 12, false), Ok(false));
        assert_eq!(l.take(other, 12, false), Ok(true));
        l.release(10);
        l.release(11);
        assert_eq!(l.take(file, 13, false), Ok(true));
        assert_eq!(l.take(file, 11, true), Ok(false));
    }

    #[test]
    fn a_refused_conversion_loses_the_lock() {
        let (mut l, file) = (Locks::new(), What::Own(1));
        assert_eq!(l.take(file, 10, true), Ok(true));
        assert_eq!(l.take(file, 11, true), Ok(true));
        assert_eq!(l.take(file, 10, false), Ok(false));
        assert_eq!(l.held.len(), 1);
        assert_eq!(l.take(file, 11, false), Ok(true));
    }
}
