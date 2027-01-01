//! User APCs: one short queue for every thread. An APC runs when its
//! thread waits alertably, or a special one before the thread's next
//! instruction, through ntdll's KiUserApcDispatcher.

use super::context;
use super::exception::frame_below;
use super::status::*;
use super::{Answer, Body, Call, Kernel, Log, Platform};
use core::fmt::Write;
use x64emu::cpu::{RAX, RSP};

const MAX_APCS: usize = 16;
/// The frame KiUserApcDispatcher gets at rsp: the CONTEXT to go back to,
/// whose first four words are the APC's arguments and routine, and the
/// machine frame its unwind data reads.
const MACHINE_AT: usize = 0x500;
const FRAME: u64 = 0x530;

const THREAD_SET_CONTEXT: u32 = 0x10;

#[derive(Clone, Copy)]
struct Apc {
    /// The slot of the thread that runs it.
    thread: u8,
    /// The timer whose routine it is, and whether it has fired: until
    /// then the APC only waits here.
    timer: Option<u8>,
    queued: bool,
    special: bool,
    routine: u64,
    args: [u64; 3],
}

/// In the order they were queued.
pub(super) struct Queue([Option<Apc>; MAX_APCS]);

impl Queue {
    pub const fn new() -> Self {
        Queue([None; MAX_APCS])
    }

    fn push(&mut self, apc: Apc) -> bool {
        let slot = self.0.iter_mut().find(|a| a.is_none());
        slot.map(|s| *s = Some(apc)).is_some()
    }

    /// The first APC that `which` picks leaves the queue.
    fn take(&mut self, which: impl Fn(&Apc) -> bool) -> Option<Apc> {
        let n = self.0.iter().position(|a| a.as_ref().is_some_and(&which))?;
        self.0[n..].rotate_left(1); // the hole moves to the end
        self.0[MAX_APCS - 1].take()
    }

    fn ready(&self, i: usize, special: bool) -> bool {
        self.0.iter().flatten().any(|a| a.is_for(i, special))
    }

    /// What is always true between two turns: an APC's thread runs, its
    /// timer is one, and the queue has no holes.
    pub fn consistent(
        &self,
        runs: impl Fn(usize) -> bool,
        is_timer: impl Fn(u8) -> bool,
    ) -> Result<(), &'static str> {
        if self.0.is_sorted_by_key(Option::is_none)
            && self
                .0
                .iter()
                .flatten()
                .all(|a| runs(a.thread.into()) && a.timer.is_none_or(&is_timer))
        {
            Ok(())
        } else {
            Err("an APC of a thread or a timer that is gone")
        }
    }

    /// The timer is set again, cancelled or gone.
    pub fn forget_timer(&mut self, object: u8) {
        while self.take(|a| a.timer == Some(object)).is_some() {}
    }
}

impl Apc {
    fn is_for(&self, i: usize, special: bool) -> bool {
        self.queued && usize::from(self.thread) == i && (self.special || !special)
    }
}

impl<P: Platform> Kernel<'_, P> {
    /// NtQueueApcThread and NtQueueApcThreadEx2.
    pub(super) fn queue_apc(
        &mut self,
        i: usize,
        handle: u64,
        routine: u64,
        args: [u64; 3],
        special: bool,
    ) -> Call<()> {
        let slot = self.thread_for(i, handle, THREAD_SET_CONTEXT)?.ok_or(STATUS_UNSUCCESSFUL)?;
        self.add_apc(Apc {
            thread: slot as u8,
            timer: None,
            queued: true,
            special,
            routine,
            args,
        })?;
        self.wake_for_apc(slot);
        Ok(())
    }

    fn add_apc(&mut self, apc: Apc) -> Call<()> {
        if self.ntdll.is_none() {
            self.gap("a user APC, which only an ntdll can run");
            return Err(STATUS_NOT_SUPPORTED);
        }
        if !self.apcs.push(apc) {
            self.gap("more than 16 user APCs");
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        Ok(())
    }

    /// Timer `object` runs `routine(context, time)` in thread `i` when it
    /// expires.
    pub(super) fn timer_apc(&mut self, i: usize, object: u8, routine: u64, arg: u64) -> Call<()> {
        self.add_apc(Apc {
            thread: i as u8,
            timer: Some(object),
            queued: false,
            special: false,
            routine,
            args: [arg, 0, 0],
        })
    }

    /// Timer `object` expired: its APC, if it is not waiting to run since
    /// an expiry before, is queued with the time.
    pub(super) fn timer_fired(&mut self, object: u8) {
        let Some(mut apc) = self.apcs.take(|a| a.timer == Some(object) && !a.queued) else {
            return;
        };
        let time = super::EPOCH.saturating_add(self.space.now);
        apc.queued = true;
        apc.args = [apc.args[0], time & 0xffff_ffff, time >> 32];
        self.apcs.push(apc); // there is room: it just left
        self.wake_for_apc(apc.thread.into());
    }

    /// An APC ends thread `i`'s wait if that is alertable.
    fn wake_for_apc(&mut self, i: usize) {
        if self.threads[i].as_ref().and_then(|t| t.wait).is_some_and(|w| w.alertable) {
            self.end_wait(i, STATUS_USER_APC);
            self.deliver_apc(i, false);
        }
    }

    /// An alertable wait begins: whether an APC is there to end it at once.
    pub(super) fn alerted(&mut self, i: usize) -> Option<Answer> {
        if !self.apcs.ready(i, false) {
            return None;
        }
        if let Some(t) = &mut self.threads[i] {
            t.cpu.gpr[RAX] = STATUS_USER_APC.into();
        }
        self.deliver_apc(i, false);
        Some(Answer::Nothing)
    }

    /// Thread `i` is about to run: a special APC comes first.
    pub(super) fn special_apc(&mut self, i: usize) {
        if self.apcs.ready(i, true) {
            self.deliver_apc(i, true);
        }
    }

    /// Thread `i` runs its next APC (if any) before what its registers say.
    pub(super) fn deliver_apc(&mut self, i: usize, special: bool) {
        let Some(apc) = self.apcs.take(|a| a.is_for(i, special)) else { return };
        if let Some(object) = apc.timer
            && let Body::Timer { due: Some(_), .. } = self.objects[usize::from(object)].body
        {
            // A periodic timer's routine waits for the next expiry.
            self.apcs.push(Apc { queued: false, ..apc });
        }
        let Some(dispatcher) = self.ntdll.as_ref().map(|n| n.apcs) else { return };
        // (The two halves of its frame one after the other, never both on
        // the kernel's stack.)
        let at = self.threads[i].as_ref().and_then(|t| frame_below(t.cpu.gpr[RSP], FRAME));
        let pushed = at.is_some_and(|at| {
            self.push_floats(i, at, MACHINE_AT - context::SIZE)
                && self.push_apc(i, dispatcher, at, &apc)
        });
        if !pushed && !self.space.out_of_memory {
            log!(self, "{}: no room on the stack for an APC's frame", self.name);
            self.fatal(i, STATUS_ACCESS_VIOLATION, None);
        }
    }

    #[inline(never)]
    fn push_apc(&mut self, i: usize, dispatcher: u64, at: u64, apc: &Apc) -> bool {
        let Some(t) = &self.threads[i] else { return false };
        let mut head = context::full(&t.cpu);
        let machine = context::machine_frame(&head);
        let [a, b, c] = apc.args;
        for (to, v) in head.chunks_exact_mut(8).zip([a, b, c, apc.routine]) {
            to.copy_from_slice(&v.to_le_bytes());
        }
        let pushed = self.push(i, at, &head) && self.push(i, at + MACHINE_AT as u64, &machine);
        if let Some(t) = &mut self.threads[i]
            && pushed
        {
            t.cpu.gpr = [0; 16];
        }
        pushed && self.enter(i, dispatcher, at)
    }

    /// Thread `i` ends: its APCs go, and the timers it set with a routine
    /// stop, their state unchanged.
    pub(super) fn drop_apcs(&mut self, i: usize) {
        while let Some(apc) = self.apcs.take(|a| usize::from(a.thread) == i) {
            if let Some(object) = apc.timer
                && let Body::Timer { due, .. } = &mut self.objects[usize::from(object)].body
            {
                *due = None;
            }
        }
    }
}
