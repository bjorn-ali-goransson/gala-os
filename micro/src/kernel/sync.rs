//! Mutants, semaphores and timers' other services.

use super::status::*;
use super::{Body, Call, EVENT_MODIFY, EVENT_QUERY, Kernel, Moment, Platform};
use core::mem::discriminant;

/// The object a wait takes when it ends, for thread `i`: whether it was a
/// mutant its owner abandoned.
pub(super) fn take(body: &mut Body, i: usize) -> bool {
    match body {
        Body::Event { auto: true, signaled } | Body::Timer { auto: true, signaled, .. } => {
            *signaled = false;
        }
        Body::Semaphore { count, .. } => *count = (*count - 1).max(0),
        Body::Mutant { owner, count, abandoned } => {
            *owner = Some(i as u8);
            // MUTANT_BASIC_INFORMATION counts down from 1 in 32 bits.
            *count = count.saturating_add(1).min(1 << 31);
            return core::mem::take(abandoned);
        }
        _ => {}
    }
    false
}

impl<P: Platform> Kernel<'_, P> {
    pub(super) fn has_handle(&self, object: u8) -> bool {
        self.handles.iter().flatten().any(|h| h.object() == object)
    }

    pub(super) fn is_timer(&self, object: u8) -> bool {
        matches!(self.objects[usize::from(object)].body, Body::Timer { .. })
    }

    // --- Mutants ----------------------------------------------------------------

    /// NtReleaseMutant(mutant, previous count)
    pub(super) fn release_mutant(&mut self, i: usize, handle: u64, previous: u64) -> Call<()> {
        let object = self.handle(handle)?.object();
        let Body::Mutant { owner, count, .. } = &mut self.objects[usize::from(object)].body else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if *owner != Some(i as u8) {
            return Err(STATUS_MUTANT_NOT_OWNED);
        }
        let before = 1i32.wrapping_sub_unsigned(*count);
        *count = count.saturating_sub(1);
        if *count == 0 {
            *owner = None;
            self.signaled(object);
        }
        self.put_if(previous, &before.to_le_bytes())
    }

    /// Thread `i` ends: the mutants it owns are abandoned.
    pub(super) fn abandon_mutants(&mut self, i: usize) {
        for n in 0..self.objects.len() {
            if let Body::Mutant { owner, count, abandoned } = &mut self.objects[n].body
                && *owner == Some(i as u8)
            {
                (*owner, *count, *abandoned) = (None, 0, true);
                self.signaled(n as u8);
            }
        }
    }

    // --- Semaphores -------------------------------------------------------------

    /// NtCreateSemaphore(out, access, attributes, initial, maximum)
    #[inline(never)]
    pub(super) fn create_semaphore(&mut self, a: [u64; 4], maximum: i32) -> Call<()> {
        let count = a[3] as i32;
        if maximum <= 0 || !(0..=maximum).contains(&count) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.create(a[0], a[1] as u32, a[2], Body::Semaphore { count, maximum })
    }

    /// NtReleaseSemaphore(semaphore, by, previous count)
    pub(super) fn release_semaphore(&mut self, handle: u64, by: i32, previous: u64) -> Call<()> {
        let (object, Body::Semaphore { count, maximum }) = self.body(handle, EVENT_MODIFY)? else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if by <= 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let now = count.checked_add(by).filter(|&n| n <= maximum);
        let now = now.ok_or(STATUS_SEMAPHORE_LIMIT_EXCEEDED)?;
        self.objects[usize::from(object)].body = Body::Semaphore { count: now, maximum };
        self.signaled(object);
        self.put_if(previous, &count.to_le_bytes())
    }

    // --- Timers -------------------------------------------------------------------

    /// NtSetTimer(timer, due, routine, context, resume, period, previous)
    #[inline(never)]
    pub(super) fn set_timer(&mut self, i: usize, a: [u64; 4], rsp: u64) -> Call<()> {
        let [handle, due, routine, context] = a;
        let resume = self.arg(rsp, 4)? as u8 != 0;
        let (period, previous) = (self.arg(rsp, 5)? as i32, self.arg(rsp, 6)?);
        let (object, Body::Timer { auto, signaled, .. }) = self.body(handle, EVENT_MODIFY)? else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if due == 0 {
            return Err(STATUS_INVALID_PARAMETER_2);
        }
        let period = u64::try_from(period).map_err(|_| STATUS_INVALID_PARAMETER_6)?;
        let due = self.get_u64(due)? as i64;
        let due = Some(self.time_of(due).into());
        self.put_if(previous, &[u8::from(signaled)])?;
        self.apcs.forget_timer(object);
        if routine != 0 {
            self.timer_apc(i, object, routine, context)?;
        }
        if resume {
            self.gap("a timer that wakes the board");
        }
        self.objects[usize::from(object)].body =
            Body::Timer { auto, signaled: false, due, period: (period * 10_000).into() };
        self.expire();
        Ok(())
    }

    /// NtCancelTimer(timer, state)
    pub(super) fn cancel_timer(&mut self, handle: u64, state: u64) -> Call<()> {
        let (object, Body::Timer { auto, signaled, .. }) = self.body(handle, EVENT_MODIFY)? else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        self.apcs.forget_timer(object);
        self.objects[usize::from(object)].body =
            Body::Timer { auto, signaled, due: None, period: Moment::default() };
        self.put_if(state, &[u8::from(signaled)])
    }

    // --- What they say of themselves -------------------------------------------------

    /// NtQueryMutant, NtQuerySemaphore, NtQueryTimer(object, class, out,
    /// length, returned): class 0, the basic information, of `like`'s type.
    #[inline(never)]
    pub(super) fn query_sync(
        &mut self,
        i: usize,
        a: [u64; 4],
        returned: u64,
        like: Body,
    ) -> Call<()> {
        let (_, body) = self.body(a[0], EVENT_QUERY)?;
        if discriminant(&body) != discriminant(&like) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        if a[1] as u32 != 0 {
            return Err(STATUS_INVALID_INFO_CLASS);
        }
        let mut b = [0u8; 16];
        let size = match body {
            Body::Mutant { owner, count, abandoned } => {
                b[..4].copy_from_slice(&1i32.wrapping_sub_unsigned(count).to_le_bytes());
                b[4] = u8::from(owner == Some(i as u8));
                b[5] = u8::from(abandoned);
                8
            }
            Body::Semaphore { count, maximum } => {
                b[..4].copy_from_slice(&count.to_le_bytes());
                b[4..8].copy_from_slice(&maximum.to_le_bytes());
                8
            }
            Body::Timer { signaled, due, .. } => {
                let left = due.map_or(0, |d| u64::from(d).saturating_sub(self.space.now));
                b[..8].copy_from_slice(&left.to_le_bytes());
                b[8] = u8::from(signaled);
                16
            }
            _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
        };
        self.answer(a[2], a[3] as u32, returned, &b[..size])
    }
}
