//! Waitable timers. Expiry runs on a kernel thread (`timers`), not in the
//! tick interrupt, so that it can queue APCs (which allocates) and drop
//! object references: it sleeps until the earliest due time, signals the
//! timers that are due, queues their APCs and re-arms periodic ones.

use super::platform;
use alloc::vec::Vec;

use super::object::{ObjectBody, ObjectRef};
use super::platform::ThreadId;
use super::status::NtStatus;
use super::thread::{self, UserApc};
use super::wait;
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;

/// Armed timers (pruned by the worker once expired or closed).
static TIMERS: IrqMutex<Vec<ObjectRef>> = IrqMutex::named("timer.list", Vec::new());
static WORKER: IrqMutex<Option<ThreadId>> = IrqMutex::named("timer.worker", None);

/// Longest the worker sleeps without looking (covers a timer armed while
/// it was computing its next wake-up).
const MAX_SLEEP_TICKS: u64 = 10;

/// 100 ns units per timer tick.
const UNITS_PER_TICK: u64 = 10_000_000 / platform::TICK_HZ;

/// The tick at which an NT due time (100 ns units: negative = relative to
/// now, positive = absolute system time) expires: never earlier than asked,
/// so partial ticks round up and one tick is added for the current one.
pub fn due_tick(due: i64, now_tick: u64, now_system: u64) -> u64 {
    let delta = if due < 0 { due.unsigned_abs() } else { (due as u64).saturating_sub(now_system) };
    if delta == 0 {
        return now_tick;
    }
    now_tick.saturating_add(delta.div_ceil(UNITS_PER_TICK) + 1)
}

/// A period in milliseconds as ticks.
pub fn period_ticks(period_ms: u32) -> u64 {
    u64::from(period_ms) * platform::TICK_HZ / 1000
}

pub fn init() -> Result<(), NtStatus> {
    let tid = platform::spawn("timers", worker, 0).map_err(|_| NtStatus::NO_MEMORY)?;
    *WORKER.lock() = Some(tid);
    Ok(())
}

fn wake_worker() {
    if let Some(tid) = *WORKER.lock() {
        platform::wake(tid);
    }
}

fn timer_of(object: &ObjectRef) -> Option<&super::object::Timer> {
    match &object.body {
        ObjectBody::Timer(t) => Some(t),
        _ => None,
    }
}

/// NtSetTimer: (re)arms `object`, resetting its signal state (`resume`: a
/// wake timer). Returns the previous signal state.
pub fn arm(
    object: &ObjectRef,
    due: u64,
    due_time: u64,
    period: u64,
    absolute: bool,
    apc: Option<(u64, u64)>,
    resume: bool,
) -> Result<bool, NtStatus> {
    let timer = timer_of(object).ok_or(NtStatus::OBJECT_TYPE_MISMATCH)?;
    let apc = match apc {
        Some((routine, context)) => {
            Some((thread::current().ok_or(NtStatus::INVALID_PARAMETER)?, routine, context))
        }
        None => None,
    };
    // Reset the signal and arm in one hold of the timer's lock, under
    // which the worker (on another CPU) also decides an expiry and signals
    // it: the worker may fire the timer as soon as it is armed, and that
    // signal must not be wiped (a waiter would sleep on a timer that has
    // already fired and been disarmed; Go's runtime hung in its first
    // short sleep that way), and an expiry of the previous setting must
    // not signal after this re-arm (smprace_test).
    let previous = {
        let mut state = timer.state.lock();
        let previous = wait::set_signal(object, 0) > 0;
        // The timer stops before it is set again: an APC its last
        // setting queued and was not delivered goes. Under the lock the
        // worker queues under, so neither an old expiry's APC comes after
        // this nor is a new one's removed.
        if let Some((thread, ..)) = state.apc.take() {
            thread::remove_timer_apcs(&thread, timer.serial);
        }
        *state =
            super::object::TimerState { due: Some(due), due_time, period, absolute, apc, resume };
        previous
    };
    // Then list it. Armed first: the worker prunes listed timers that are
    // not armed, and one listed before its due time was set could be
    // pruned in between and never fire (timer_test lost 50 ms timers so,
    // now and then).
    {
        let mut timers = TIMERS.lock();
        if !timers.iter().any(|t| KArc::ptr_eq(t, object))
            && timers.try_push(object.clone()).is_err()
        {
            *timer.state.lock() = super::object::TimerState::default();
            return Err(NtStatus::NO_MEMORY);
        }
    }
    wake_worker();
    Ok(previous)
}

/// Lists a timer a kernel handover carried over armed (its state set):
/// the worker fires it at its due tick, at once if that has passed.
pub fn adopt(object: &ObjectRef) -> Result<(), NtStatus> {
    if timer_of(object).is_none() {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    TIMERS.lock().try_push(object.clone()).map_err(|_| NtStatus::NO_MEMORY)?;
    wake_worker();
    Ok(())
}

/// NtCancelTimer: disarms `object`. Returns its signal state.
pub fn cancel(object: &ObjectRef) -> Result<bool, NtStatus> {
    let timer = timer_of(object).ok_or(NtStatus::OBJECT_TYPE_MISMATCH)?;
    let mut state = timer.state.lock();
    // CancelWaitableTimer cancels outstanding APCs (under the lock the
    // worker queues under); the signal stays.
    if let Some((thread, ..)) = state.apc.take() {
        thread::remove_timer_apcs(&thread, timer.serial);
    }
    *state = super::object::TimerState::default();
    drop(state);
    Ok(timer.dispatcher.signal_state() > 0)
}

/// Thread `thread` ends: the timers it set with a routine are cancelled,
/// their signal state unchanged (SetWaitableTimer: "If the thread that
/// set the timer terminates and there is an associated completion
/// routine, the timer is canceled").
pub fn setter_exited(thread: &ObjectRef) {
    let armed: Vec<ObjectRef> = {
        let list = TIMERS.lock();
        let mut copy = Vec::new();
        if copy.try_reserve(list.len()).is_err() {
            crate::warn!("timer: no memory to cancel the timers of an ending thread");
            return;
        }
        for t in list.iter() {
            let _ = copy.try_push(t.clone());
        }
        copy
    };
    for object in &armed {
        let Some(timer) = timer_of(object) else { continue };
        let mut state = timer.state.lock();
        if state.apc.as_ref().is_some_and(|(t, ..)| KArc::ptr_eq(t, thread)) {
            *state = super::object::TimerState::default();
        }
    }
}

/// 100 ns units until `object` expires as asked (0 if disarmed or due).
pub fn remaining(object: &ObjectRef) -> i64 {
    let Some(timer) = timer_of(object) else { return 0 };
    let state = timer.state.lock();
    state.due.map_or(0, |_| state.due_time.saturating_sub(platform::system_time()) as i64)
}

/// The earliest armed wake timer's expiry (NT system time) and how many
/// wake timers are armed; None without one. For the sleep (`acpi::sleep`,
/// at the point of no return: the programs are stopped, so none changes
/// while it looks).
pub fn earliest_resume() -> Option<(u64, u32)> {
    let list = TIMERS.lock();
    let mut earliest: Option<u64> = None;
    let mut n = 0u32;
    for t in list.iter().filter(|t| t.handle_count() > 0) {
        let Some(timer) = timer_of(t) else { continue };
        let state = timer.state.lock();
        if state.resume && state.due.is_some() {
            n += 1;
            earliest = Some(earliest.map_or(state.due_time, |e| e.min(state.due_time)));
        }
    }
    earliest.map(|e| (e, n))
}

/// The absolute system time of an NT due time (negative = relative).
pub fn due_system_time(due: i64, now_system: u64) -> u64 {
    if due < 0 { now_system.saturating_add(due.unsigned_abs()) } else { due as u64 }
}

/// The system time moved on its own (`wait::system_time_changed`):
/// absolute timers are looked at again.
pub fn system_time_changed() {
    wake_worker();
}

fn worker(_: usize) {
    loop {
        let now = platform::ticks();
        let system_now = platform::system_time();
        let timers: Vec<ObjectRef> = {
            let mut list = TIMERS.lock();
            // A timer nobody has a handle to any more is dropped (Windows
            // deletes it with its last handle).
            list.retain(|t| {
                let open = t.handle_count() > 0;
                if !open && let Some(timer) = timer_of(t) {
                    *timer.state.lock() = super::object::TimerState::default();
                }
                open && timer_of(t).is_some_and(|x| x.state.lock().due.is_some())
            });
            let mut copy = Vec::new();
            if copy.try_reserve(list.len()).is_ok() {
                for t in list.iter() {
                    let _ = copy.try_push(t.clone());
                }
            }
            copy
        };
        let mut next = now + MAX_SLEEP_TICKS;
        for object in &timers {
            let Some(timer) = timer_of(object) else { continue };
            // Decided and signaled in one hold of the timer's lock: a
            // re-arm (`arm`) or cancel in between would otherwise be
            // followed by this stale expiry's signal (smprace_test). Lock
            // order: the timer's state, then the dispatcher, then a
            // thread's APC queue.
            {
                let mut state = timer.state.lock();
                // An absolute due time is due when the system time reaches
                // it, wherever the system time was moved meanwhile.
                if state.absolute && state.due.is_some() {
                    state.due = Some(if state.due_time <= system_now {
                        now
                    } else {
                        due_tick(state.due_time as i64, now, system_now)
                    });
                }
                match state.due {
                    Some(due) if due <= now => {
                        state.absolute = false;
                        wait::set_signal(object, 1);
                        // Queued under the lock, so a re-arm or cancel
                        // (which remove it) comes wholly before or after;
                        // and once only: a timer has one APC outstanding,
                        // so a periodic timer whose thread is not
                        // alertable queues it once, not once per expiry.
                        if let Some((thread, routine, context)) = &state.apc
                            && !thread::timer_apc_queued(thread, timer.serial)
                        {
                            // TimerApcRoutine(TimerContext, TimerLowValue,
                            // TimerHighValue)
                            let at = platform::system_time();
                            let args = [*context, at & 0xffff_ffff, at >> 32];
                            let apc = UserApc::new(*routine, args, false).of_timer(timer.serial);
                            let _ = thread::queue_user_apc(thread, apc);
                        }
                        if state.period > 0 {
                            let mut d = due;
                            while d <= now {
                                d += state.period;
                                state.due_time += state.period * UNITS_PER_TICK;
                            }
                            state.due = Some(d);
                            next = next.min(d);
                        } else {
                            // Disarmed; `apc` stays, naming where its
                            // APC may wait, for a cancel or re-arm to
                            // remove it.
                            state.due = None;
                        }
                    }
                    Some(due) => next = next.min(due),
                    None => {}
                }
            }
        }
        drop(timers);
        platform::prepare_wait(Some(next.max(now + 1)));
        platform::wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn due_times_never_expire_early() {
        // 1 ms ticks: 50 ms relative from tick 100 -> after 50 whole ticks
        // plus the current one.
        assert_eq!(due_tick(-500_000, 100, 0), 151);
        // A partial tick rounds up.
        assert_eq!(due_tick(-5_001, 100, 0), 102);
        // Absolute: 30 ms after now.
        assert_eq!(due_tick(1_300_000, 7, 1_000_000), 38);
        // Past or zero: due now.
        assert_eq!(due_tick(500, 7, 1_000_000), 7);
        assert_eq!(due_tick(0, 7, 1_000_000), 7);
        // The asked-for expiry, for RemainingTime.
        assert_eq!(due_system_time(-500_000, 1_000_000), 1_500_000);
        assert_eq!(due_system_time(1_300_000, 1_000_000), 1_300_000);
        assert_eq!(period_ticks(20), 20);
    }
}
