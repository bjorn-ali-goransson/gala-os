//! The handles of windows, menus and what draws: places in one table, each
//! with a block of the heap and what it is. A handle of another kind, or
//! none, is found out.

use crate::gdi32::{Bitmap, Brush, Dc, Font, Pen};
use crate::menu::Menu;
use crate::user32::Window;
use crate::*;

pub const OBJECTS: usize = 128;
/// The first handle; each next one is 4 more, as Windows' are.
const FIRST: usize = 0x100;

#[derive(Clone, Copy)]
pub struct Slot {
    kind: u8,
    at: *mut u8,
}

impl Slot {
    pub const FREE: Self = Slot { kind: 0, at: core::ptr::null_mut() };
}

/// What a handle can be of.
pub trait Kind: 'static {
    const KIND: u8;
}

macro_rules! kinds {
    ($($number:literal $kind:ty),*) => { $(impl Kind for $kind { const KIND: u8 = $number; })* };
}
kinds!(1 Dc, 2 Pen, 3 Brush, 4 Font, 5 Bitmap, 6 Window, 7 Menu);

fn table() -> &'static mut [Slot; OBJECTS] {
    // SAFETY: the window state's, borrowed for one look at a time.
    unsafe { &mut (*user32::gui()).objects }
}

/// What the handle stands for. (One thread has windows, and nothing here
/// keeps the answer over a call of the program's that could delete it
/// without asking again.)
pub fn object<T: Kind>(h: Handle) -> Option<&'static mut T> {
    let slot = table().get(h.checked_sub(FIRST)? / 4)?;
    if slot.kind != T::KIND || !h.is_multiple_of(4) {
        return None;
    }
    // SAFETY: `insert` put a T there.
    Some(unsafe { &mut *slot.at.cast::<T>() })
}

/// 0: no room.
pub fn insert<T: Kind>(value: T) -> Handle {
    let Some(n) = table().iter().position(|s| s.kind == 0) else {
        missing("gdi32.dll: more than 128 windows, menus and things to draw with");
        return 0;
    };
    let at = heap::HeapAlloc(1, 0, size_of::<T>()).cast::<T>();
    if at.is_null() {
        return 0;
    }
    // SAFETY: a block of T's size, 16-aligned.
    unsafe { at.write(value) };
    table()[n] = Slot { kind: T::KIND, at: at.cast() };
    let g = user32::g();
    g.places = g.places.max(n + 1);
    FIRST + 4 * n
}

pub fn delete<T: Kind>(h: Handle) -> bool {
    if object::<T>(h).is_none() {
        set_error(ERROR_INVALID_HANDLE);
        return false;
    }
    let slot = core::mem::replace(&mut table()[(h - FIRST) / 4], Slot::FREE);
    // SAFETY: the block `insert` took, with a T in it.
    unsafe {
        slot.at.cast::<T>().drop_in_place();
        heap::HeapFree(1, 0, slot.at);
    }
    true
}

/// The handles of a kind, the oldest place first.
pub fn all<T: Kind>() -> impl DoubleEndedIterator<Item = Handle> {
    (0..user32::g().places).filter(|&n| table()[n].kind == T::KIND).map(|n| FIRST + 4 * n)
}

/// A copy of a caller's string on the heap, as UTF-16 with its length
/// before it: menus and windows keep their text so.
pub struct Text(*mut u16);

impl Text {
    pub const NONE: Self = Text(core::ptr::null_mut());

    pub fn new(bytes: &[u8]) -> Self {
        Self::of(ansi::units(bytes))
    }

    pub fn of(units: impl Iterator<Item = u16> + Clone) -> Self {
        let count = units.clone().count().min(0xffff);
        if count == 0 {
            return Self::NONE;
        }
        let at = heap::HeapAlloc(1, 0, 2 * count + 2).cast::<u16>();
        if !at.is_null() {
            // SAFETY: a block of that size.
            unsafe {
                at.write(count as u16);
                units.take(count).enumerate().for_each(|(n, u)| at.add(n + 1).write(u));
            }
        }
        Text(at)
    }

    pub fn get(&self) -> &[u16] {
        if self.0.is_null() {
            return &[];
        }
        // SAFETY: as `new` made it.
        unsafe { core::slice::from_raw_parts(self.0.add(1), self.0.read().into()) }
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        // SAFETY: the block `new` took, or null.
        unsafe { heap::HeapFree(1, 0, self.0.cast()) };
    }
}
