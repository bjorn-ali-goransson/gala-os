//! The scheduler's uses of `unsafe`: switching address space and context,
//! and what a thread finds about itself without the scheduler's lock
//! (`Own`).

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, compiler_fence};

use super::cputime::Split;
use super::{Object, ThreadId};
use crate::arch::context::{self, Context};
use crate::arch::{paging, percpu};
use crate::mm::heap::{KArc, KArcCell};

/// A thread's own block: what the thread itself asks for on every system
/// call and every return to its program, which it finds through its
/// processor's per-CPU block (`percpu::own`, set by the switch to it)
/// instead of under the scheduler's lock. Behind the lock, each
/// processor's every call waited for the others' only to learn who its
/// caller is. The thread's record holds the block; it is freed with the
/// record, once the thread is dead and off every CPU (`reap`).
pub(super) struct Own {
    /// Its id, once it is in the table: before it runs.
    id: AtomicUsize,
    /// Something is asked of it before it goes back to its program
    /// (`sched::ask`).
    asked: AtomicBool,
    /// What it is to the layer above. Replaced by the thread itself only,
    /// with the scheduler's lock held: the thread reads it without the
    /// lock, everyone else under it.
    object: KArcCell<Object>,
    /// How long it has run less what the clock says (wrapping), while it
    /// runs: set when it is given a processor. With the clock's time, how
    /// long it has run by now.
    turn: AtomicU64,
    /// How that time divides between its program and the kernel.
    pub(super) split: Split,
}

impl Own {
    pub(super) const fn new() -> Self {
        Self {
            id: AtomicUsize::new(0),
            asked: AtomicBool::new(false),
            object: KArcCell::empty(),
            turn: AtomicU64::new(0),
            split: Split::new(),
        }
    }

    /// The thread, which has run for `ran`, is given a processor at `now`.
    pub(super) fn took_cpu(&self, ran: u64, now: u64) {
        self.turn.store(ran.wrapping_sub(now), Ordering::Relaxed);
    }

    pub(super) fn set_id(&self, id: ThreadId) {
        self.id.store(id.as_usize(), Ordering::Relaxed);
    }

    /// Asks the thread to look around on its way back to its program. What
    /// is asked for is stored first, where `on_user_return` looks: the
    /// thread that sees this sees that.
    pub(super) fn ask(&self) {
        self.asked.store(true, Ordering::Release);
    }

    /// The object, for a thread other than its own: called with the
    /// scheduler's lock held.
    pub(super) fn object_under_lock(&self) -> Option<KArc<Object>> {
        // SAFETY: `replace_object` runs under the scheduler's lock only.
        unsafe { self.object.get() }
    }

    /// Puts `object` in and hands back what was there. The thread calls it
    /// for itself, with the scheduler's lock held.
    pub(super) fn replace_object(&self, object: Option<KArc<Object>>) -> Option<KArc<Object>> {
        self.object.replace(object)
    }
}

/// The running thread's block; None before the scheduler has a thread
/// here. Private: the reference must not outlive the thread, which `f`'s
/// call cannot.
fn own<R>(f: impl FnOnce(&Own) -> R) -> Option<R> {
    // SAFETY: the pointer is what `install_own` or the switch to the
    // running thread put into this CPU's per-CPU block: the caller's own
    // block, wherever the caller runs (one load; a move to another CPU
    // right after changes nothing about it). The record that holds the
    // block is alive while its thread runs.
    unsafe { percpu::own().cast::<Own>().as_ref() }.map(f)
}

/// Makes `own` the block of the thread running here: a thread that was
/// not switched to (the boot thread, an AP's idle thread). Called with
/// interrupts disabled.
pub(super) fn install_own(own: &KArc<Own>) {
    percpu::set_own(core::ptr::from_ref::<Own>(own).cast());
}

/// The running thread's id (the boot thread's before there is a
/// scheduler).
#[inline]
pub(super) fn own_id() -> ThreadId {
    ThreadId::from_raw(own(|o| o.id.load(Ordering::Relaxed)).unwrap_or(0))
}

/// Whether something is asked of the running thread (`Own::ask`).
#[inline]
pub(super) fn own_asked() -> bool {
    own(|o| o.asked.load(Ordering::Relaxed)).unwrap_or(false)
}

/// `own_asked`, and nothing is asked any more: what was is looked at next.
pub(super) fn take_own_asked() -> bool {
    // Acquire: what was asked for is seen by the look that follows.
    own(|o| o.asked.swap(false, Ordering::AcqRel)).unwrap_or(false)
}

/// Tells `f` how long the running thread has run, for its own block's
/// `split`; the clock's time at that moment.
#[inline]
pub(super) fn own_time(f: impl Fn(&Split, u64)) -> u64 {
    own(|o| {
        loop {
            let turn = o.turn.load(Ordering::Relaxed);
            compiler_fence(Ordering::SeqCst);
            let now = crate::time::raw_monotonic_ns();
            compiler_fence(Ordering::SeqCst);
            // Another turn since: it was off its processor between the two.
            if o.turn.load(Ordering::Relaxed) == turn {
                f(&o.split, now.wrapping_add(turn));
                return now;
            }
        }
    })
    .unwrap_or_else(crate::time::raw_monotonic_ns)
}

/// The running thread's object.
#[inline]
pub(super) fn own_object() -> Option<KArc<Object>> {
    own(|o| {
        // SAFETY: only the thread itself replaces its object, and it is
        // here.
        unsafe { o.object.get() }
    })
    .flatten()
}

/// What to install for the thread being switched to.
pub(super) struct Target {
    pub context: *const Context,
    pub kernel_stack_top: Option<u64>,
    /// Its own block, which its record holds.
    pub own: *const Own,
    /// PML4 to load: the thread's user space, or the kernel's.
    pub root: u64,
    pub user_gs_base: u64,
    /// The user FS base (0 but for Linux threads and WOW64 threads).
    pub user_fs_base: u64,
    /// The thread runs 32-bit code (WOW64): `user_fs_base` is its 32-bit
    /// TEB, loaded as the FS segment.
    pub teb32: bool,
    /// Its personality (where its system calls are dispatched).
    pub personality: crate::personality::Personality,
    /// Its client id (0: a kernel thread).
    pub client: u64,
    /// Its debug registers: what it watches, and the status a debug trap
    /// left it. Default (nothing armed) for kernel threads and for every
    /// user thread that never armed one.
    pub debug: crate::arch::x64_frames::DebugRegs,
}

/// Switches from the context at `from` to `to`.
///
/// Only `sched::schedule` calls this, and it guarantees:
/// - interrupts are disabled;
/// - both contexts live in boxed `Thread`s, which are never freed (only
///   their stacks and address spaces are, once dead and switched away from);
/// - `to.context` is a saved or fresh context of a thread that is not
///   running, with a live stack, and `from` is the current thread's;
/// - `to.own` is that thread's block, which its record holds;
/// - `to.root` is the kernel root or the root of a `UserSpace` kept alive by
///   the thread's `KArc`.
pub(super) fn switch(from: *const Context, to: Target) {
    if let Some(top) = to.kernel_stack_top {
        percpu::set_kernel_stack(top);
    }
    percpu::set_user_gs_base(to.user_gs_base);
    if to.teb32 {
        // A WOW64 thread: its 32-bit TEB (its FS base) as the FS segment.
        percpu::load_teb32(to.user_fs_base as u32);
    }
    percpu::set_user_fs_base(to.user_fs_base);
    percpu::set_personality(to.personality);
    percpu::set_client(to.client);
    percpu::set_own(to.own.cast());

    percpu::load_debug_regs(&to.debug);
    // SAFETY: see above.
    unsafe {
        paging::activate(to.root);
        context::switch(&*from, &*to.context);
    }
}

/// The x87/SSE/AVX state `context` was saved with. The scheduler calls
/// this with its lock held for a thread that is on no CPU (`on_cpu`
/// false), so no switch writes the area meanwhile.
pub(super) fn saved_xstate(context: &Context) -> crate::arch::xstate::XState {
    // SAFETY: see above: the thread is not running and cannot start while
    // the scheduler's lock is held.
    unsafe { context.saved_xstate() }
}
