//! Mutants, semaphores, timers' other services, and the names of objects.

use super::status::*;
use super::{Body, Call, EVENT_MODIFY, EVENT_QUERY, Kernel, Platform};
use crate::pe::{u16_at, u32_at, u64_at};
use core::mem::discriminant;

const MAX_NAMES: usize = 8;
/// The one directory: names are kept without it.
const DIRECTORY: &[u8] = b"\\BaseNamedObjects\\";
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJ_OPENIF: u32 = 0x80;

#[derive(Clone, Copy)]
pub(super) struct Name {
    object: u8,
    len: u8,
    text: [u8; 46],
}

pub(super) type Names = [Option<Name>; MAX_NAMES];
pub(super) const NO_NAMES: Names = [None; MAX_NAMES];

impl Name {
    pub fn object(&self) -> u8 {
        self.object
    }

    fn is(&self, o: &Name, any_case: bool) -> bool {
        let text = |n: &Name| (n.len, n.text);
        if any_case {
            self.len == o.len && self.text.eq_ignore_ascii_case(&o.text)
        } else {
            text(self) == text(o)
        }
    }
}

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
    // --- Names ----------------------------------------------------------------

    /// The name in OBJECT_ATTRIBUTES and its flags; None: no name.
    fn name_of(&mut self, attributes: u64) -> Call<Option<(Name, u32)>> {
        if attributes == 0 {
            return Ok(None);
        }
        let a: [u8; 0x20] = self.get(attributes)?;
        let string = u64_at(&a, 0x10).unwrap_or(0);
        if string == 0 {
            return Ok(None);
        }
        let s: [u8; 16] = self.get(string)?;
        let bytes = u16_at(&s, 0).unwrap_or(0);
        if !bytes.is_multiple_of(2) {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let mut name = Name { object: 0, len: 0, text: [0; 46] };
        let at = u64_at(&s, 8).unwrap_or(0);
        let mut known = u64_at(&a, 8) == Some(0);
        for n in 0..usize::from(bytes / 2) {
            let c = u16::from_le_bytes(self.get(at.wrapping_add(2 * n as u64))?);
            let c = u8::try_from(c).unwrap_or(0xff);
            known &= c.is_ascii();
            if let Some(d) = DIRECTORY.get(n) {
                known &= d.eq_ignore_ascii_case(&c);
            } else if let Some(slot) = name.text.get_mut(n - DIRECTORY.len()) {
                *slot = c;
                name.len += 1;
            } else {
                known = false;
            }
            if !known {
                break;
            }
        }
        if !known || name.len == 0 {
            self.gap("an object's name that is long or not in \\BaseNamedObjects");
            return Err(STATUS_NOT_SUPPORTED);
        }
        Ok(Some((name, u32_at(&a, 0x18).unwrap_or(0))))
    }

    fn named(&self, name: &Name, flags: u32) -> Option<u8> {
        let any_case = flags & OBJ_CASE_INSENSITIVE != 0;
        self.names.iter().flatten().find(|n| n.is(name, any_case)).map(|n| n.object)
    }

    /// A new object, or with OBJ_OPENIF the one that has its name, and a
    /// handle to it in `out`. (The error may be STATUS_OBJECT_NAME_EXISTS,
    /// which tells the program it got the latter.)
    pub(super) fn create(
        &mut self,
        out: u64,
        access: u32,
        attributes: u64,
        body: Body,
    ) -> Call<()> {
        let name = self.name_of(attributes)?;
        if let Some((name, flags)) = &name
            && let Some(object) = self.named(name, *flags)
        {
            if flags & OBJ_OPENIF == 0 {
                return Err(STATUS_OBJECT_NAME_COLLISION);
            }
            self.give_same(out, object, access, body)?;
            return Err(STATUS_OBJECT_NAME_EXISTS);
        }
        let slot = self.names.iter().position(Option::is_none);
        if name.is_some() && slot.is_none() {
            self.gap("more than 8 named objects");
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let object = self.new_object(body).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        self.give(out, object, access)?;
        if let (Some((name, _)), Some(slot)) = (name, slot) {
            self.names[slot] = Some(Name { object, ..name });
        }
        Ok(())
    }

    /// NtOpenMutant, NtOpenSemaphore, NtOpenTimer: a named object of
    /// `like`'s type.
    pub(super) fn open(&mut self, out: u64, access: u32, attributes: u64, like: Body) -> Call<()> {
        let (name, flags) = self.name_of(attributes)?.ok_or(STATUS_OBJECT_NAME_INVALID)?;
        let object = self.named(&name, flags).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        self.give_same(out, object, access, like)
    }

    fn give_same(&mut self, out: u64, object: u8, access: u32, like: Body) -> Call<()> {
        let o = &mut self.objects[usize::from(object)];
        if discriminant(&o.body) != discriminant(&like) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        o.refs += 1;
        self.give(out, object, access)
    }

    pub(super) fn has_handle(&self, object: u8) -> bool {
        self.handles.iter().flatten().any(|h| h.object == object)
    }

    pub(super) fn is_timer(&self, object: u8) -> bool {
        matches!(self.objects[usize::from(object)].body, Body::Timer { .. })
    }

    /// A handle to `object` was closed: with the last one its name goes.
    pub(super) fn unname(&mut self, object: u8) {
        if !self.has_handle(object) {
            for name in self.names.iter_mut().filter(|n| n.is_some_and(|n| n.object == object)) {
                *name = None;
            }
        }
    }

    // --- Mutants ----------------------------------------------------------------

    /// NtReleaseMutant(mutant, previous count)
    pub(super) fn release_mutant(&mut self, i: usize, handle: u64, previous: u64) -> Call<()> {
        let object = self.handle(handle)?.object;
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
        let due = Some(self.time_of(due));
        self.put_if(previous, &[u8::from(signaled)])?;
        self.apcs.forget_timer(object);
        if routine != 0 {
            self.timer_apc(i, object, routine, context)?;
        }
        if resume {
            self.gap("a timer that wakes the board");
        }
        self.objects[usize::from(object)].body =
            Body::Timer { auto, signaled: false, due, period: period * 10_000 };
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
            Body::Timer { auto, signaled, due: None, period: 0 };
        self.put_if(state, &[u8::from(signaled)])
    }

    // --- What they say of themselves -------------------------------------------------

    /// NtQueryMutant, NtQuerySemaphore, NtQueryTimer(object, class, out,
    /// length, returned): class 0, the basic information, of `like`'s type.
    pub(super) fn query_object(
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
                let left = due.map_or(0, |d| d.saturating_sub(self.space.now));
                b[..8].copy_from_slice(&left.to_le_bytes());
                b[8] = u8::from(signaled);
                16
            }
            _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
        };
        self.answer(a[2], a[3] as u32, returned, &b[..size])
    }
}
