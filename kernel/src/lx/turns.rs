//! How a Linux thread gets its turns (sched(7); user/lx/sched_test and
//! urgent_test are the spec, recorded on Linux): sched_setscheduler,
//! sched_getscheduler, sched_setparam, sched_getparam and the priorities a
//! policy has.
//!
//! - SCHED_FIFO and SCHED_RR with priority 1 to 99 are the scheduler's
//!   urgent threads (`sched::Urgency`): they go before all others, the
//!   higher priority first. They are a power over every other program, so
//!   only uid 0 may ask for them (Linux's CAP_SYS_NICE; RLIMIT_RTPRIO is 0,
//!   as there by default).
//! - SCHED_OTHER, SCHED_BATCH and SCHED_IDLE are kept and reported. The
//!   scheduler gives all three the same turns.
//! - A thread and a child have their creator's, or the ordinary one if the
//!   creator asked for SCHED_RESET_ON_FORK.
//!
//! Not here: SCHED_DEADLINE and sched_setattr (ENOSYS, ledgered).

use super::dispatch::{Call, Result};
use super::errno::{EFAULT, EINVAL, EPERM, ESRCH};
use super::state::LxProcess;
use crate::nt::object::{ObjectBody, ObjectRef};
use crate::nt::platform::Urgency;

const OTHER: u32 = 0;
const FIFO: u32 = 1;
const RR: u32 = 2;
const BATCH: u32 = 3;
const IDLE: u32 = 5;
const RESET_ON_FORK: u32 = 0x4000_0000;

/// A thread's policy and priority.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Turns {
    policy: u32,
    priority: u32,
    reset_on_fork: bool,
}

impl Turns {
    /// What a program asked for, if there is such a thing.
    fn asked(policy: u32, priority: u32) -> core::result::Result<Turns, u16> {
        let t = Turns {
            policy: policy & !RESET_ON_FORK,
            priority,
            reset_on_fork: policy & RESET_ON_FORK != 0,
        };
        let (least, most) = priorities(u64::from(t.policy))?;
        if (least..=most).contains(&u64::from(priority)) { Ok(t) } else { Err(EINVAL) }
    }

    fn urgency(self) -> Urgency {
        Urgency::new(self.priority as u8, self.policy != FIFO)
    }

    /// What its new thread or child has.
    fn inherited(self) -> Turns {
        match (self.reset_on_fork, self.policy) {
            (false, _) => self,
            (true, FIFO | RR) => Turns::default(),
            (true, _) => Turns { reset_on_fork: false, ..self },
        }
    }

    /// Whether a thread that has these may ask for `new` without privilege:
    /// nothing more urgent, and RESET_ON_FORK stays once it is set.
    fn allows(self, new: Turns) -> bool {
        let same_or_less =
            new.priority == 0 || new.policy == self.policy && new.priority <= self.priority;
        same_or_less && (new.reset_on_fork || !self.reset_on_fork)
    }
}

/// The least and the highest priority of a policy.
pub fn priorities(policy: u64) -> core::result::Result<(u64, u64), u16> {
    match policy as u32 {
        FIFO | RR => Ok((1, u64::from(crate::sched::MOST_LEVEL))),
        OTHER | BATCH | IDLE => Ok((0, 0)),
        _ => Err(EINVAL),
    }
}

/// The thread `pid` names (0: the caller): its process and core id.
fn target(call: &Call<'_>, pid: u64) -> core::result::Result<(Option<Process>, u64), u16> {
    match pid as u32 as i32 {
        0 => Ok((None, call.tid)),
        p if p < 0 => Err(EINVAL),
        p => super::state::find_thread(p as u64).map(|(l, t)| (Some(l), t)).ok_or(ESRCH),
    }
}
type Process = crate::mm::heap::KArc<LxProcess>;

fn apply(object: &ObjectRef, turns: Turns) {
    if let ObjectBody::Thread(t) = &object.body {
        t.set_urgency(turns.urgency());
    }
}

fn set(call: &Call<'_>, pid: u64, policy: Option<u32>, param: u64) -> Result {
    if param == 0 || (pid as u32 as i32) < 0 {
        return Err(EINVAL);
    }
    let mut bytes = [0u8; 4];
    call.process.read(param, &mut bytes).map_err(|_| EFAULT)?;
    let priority = u32::from_le_bytes(bytes);
    let (process, tid) = target(call, pid)?;
    let lx = process.as_deref().unwrap_or(&call.lx);
    let now = lx.turns(tid).ok_or(ESRCH)?;
    let same = now.policy | if now.reset_on_fork { RESET_ON_FORK } else { 0 };
    let new = Turns::asked(policy.unwrap_or(same), priority)?;
    let uid = super::identity::of_process(&call.process).uid;
    if uid != 0 {
        let theirs = crate::nt::process::by_id(lx.pid)
            .map(|p| super::identity::of_process(&p).uid)
            .ok_or(ESRCH)?;
        if theirs != uid || !now.allows(new) {
            return Err(EPERM);
        }
    }
    let object = crate::nt::thread::object_by_id(tid).ok_or(ESRCH)?;
    lx.set_turns(tid, new);
    if new.urgency() != now.urgency() {
        crate::info!(
            "lx: pid {} thread {tid}: urgency {} to {} (policy {})",
            lx.pid,
            now.priority,
            new.priority,
            new.policy
        );
    }
    apply(&object, new);
    Ok(0)
}

/// sched_setscheduler(pid, policy, param).
pub fn setscheduler(call: &Call<'_>, pid: u64, policy: u64, param: u64) -> Result {
    if (policy as i32) < 0 {
        return Err(EINVAL);
    }
    set(call, pid, Some(policy as u32), param)
}

/// sched_setparam(pid, param): another priority under the same policy.
pub fn setparam(call: &Call<'_>, pid: u64, param: u64) -> Result {
    set(call, pid, None, param)
}

fn get(call: &Call<'_>, pid: u64) -> core::result::Result<Turns, u16> {
    let (process, tid) = target(call, pid)?;
    process.as_deref().unwrap_or(&call.lx).turns(tid).ok_or(ESRCH)
}

/// sched_getscheduler(pid): the policy, with SCHED_RESET_ON_FORK if set.
pub fn getscheduler(call: &Call<'_>, pid: u64) -> Result {
    let t = get(call, pid)?;
    Ok(u64::from(t.policy | if t.reset_on_fork { RESET_ON_FORK } else { 0 }))
}

/// sched_getparam(pid, param): the priority.
pub fn getparam(call: &Call<'_>, pid: u64, param: u64) -> Result {
    if param == 0 {
        return Err(EINVAL);
    }
    let t = get(call, pid)?;
    call.process.write(param, &t.priority.to_le_bytes()).map_err(|_| EFAULT)?;
    Ok(0)
}

/// The calling thread's new thread or child `tid` of `lx` (`object`, which
/// does not run yet) gets what it inherits.
pub fn inherit(call: &Call<'_>, lx: &LxProcess, tid: u64, object: &ObjectRef) {
    let turns = call.lx.turns(call.tid).unwrap_or_default().inherited();
    lx.set_turns(tid, turns);
    apply(object, turns);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_may_ask_for_less_and_never_for_more() {
        let t = |policy, priority| Turns::asked(policy, priority).unwrap();
        let ordinary = Turns::default();
        assert!(ordinary.allows(t(OTHER, 0)) && ordinary.allows(t(BATCH | RESET_ON_FORK, 0)));
        assert!(!ordinary.allows(t(FIFO, 1)) && !ordinary.allows(t(RR, 99)));
        // One that root made urgent may step down, and not up again.
        assert!(t(FIFO, 5).allows(t(FIFO, 4)) && t(FIFO, 5).allows(t(OTHER, 0)));
        assert!(!t(FIFO, 5).allows(t(FIFO, 6)) && !t(FIFO, 5).allows(t(RR, 5)));
        assert!(!t(OTHER | RESET_ON_FORK, 0).allows(ordinary));
    }

    #[test]
    fn priorities_fit_their_policy() {
        assert_eq!(Turns::asked(FIFO, 0), Err(EINVAL));
        assert_eq!(Turns::asked(RR, 100), Err(EINVAL));
        assert_eq!(Turns::asked(OTHER, 1), Err(EINVAL));
        assert_eq!(Turns::asked(4, 0), Err(EINVAL));
        assert!(!Turns::asked(FIFO, 1).unwrap().urgency().in_turns());
        assert!(Turns::asked(RR, 1).unwrap().urgency().in_turns());
    }

    #[test]
    fn a_child_has_its_creators_unless_that_is_reset() {
        let fifo = Turns::asked(FIFO, 7).unwrap();
        assert_eq!(fifo.inherited(), fifo);
        assert_eq!(Turns::asked(FIFO | RESET_ON_FORK, 7).unwrap().inherited(), Turns::default());
        let batch = Turns::asked(BATCH | RESET_ON_FORK, 0).unwrap().inherited();
        assert_eq!((batch.policy, batch.reset_on_fork), (BATCH, false));
    }
}
