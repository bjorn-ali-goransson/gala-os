//! Touch on the desktop: each contact a touch screen reports
//! (`input::positioned`, `touch_event`) becomes a pointer of type
//! PT_TOUCH, as Windows' pointer input has it (Microsoft's "Pointer Input
//! Messages and Notifications" and the WM_POINTER* pages). A contact that
//! goes down in a window's client area is that window's until it lifts
//! (the pointer's implicit capture): the window gets WM_POINTERENTER and
//! WM_POINTERDOWN, WM_POINTERUPDATE as it moves, WM_POINTERUP and
//! WM_POINTERLEAVE as it lifts, each with the screen point in lParam,
//! the pointer ID and POINTER_MESSAGE_FLAG_* in wParam, and the pointer
//! type and frame beside them (`InputEvent::extra`, which user32 reads
//! for GetPointerInfo). The first contact down while none is, is the
//! primary one: it moves the mouse pointer with it, and user32's
//! DefWindowProc makes its messages the legacy mouse messages a program
//! that does not handle WM_POINTER gets (`user32::pointer`). A primary
//! contact that goes down anywhere else (the taskbar, a caption, the
//! start menu, UAC's prompt) is the left button there, as a mouse's
//! press; another contact there goes nowhere.

use super::{Desktop, Hit, Rect};
use crate::nt::winstate::{
    WM_POINTERDOWN, WM_POINTERENTER, WM_POINTERLEAVE, WM_POINTERUP, WM_POINTERUPDATE,
};
use crate::usb::hid::Phase;
use alloc::vec::Vec;

/// Contacts the desktop follows at once (`usb::touch::MAX_CONTACTS`).
pub const CONTACTS: usize = crate::usb::touch::MAX_CONTACTS;

/// POINTER_MESSAGE_FLAG_* (winuser.h's values, Microsoft's WM_POINTERDOWN
/// page): in a pointer message's wParam high word.
pub const FLAG_NEW: u64 = 0x1;
pub const FLAG_INRANGE: u64 = 0x2;
pub const FLAG_INCONTACT: u64 = 0x4;
pub const FLAG_FIRSTBUTTON: u64 = 0x10;
pub const FLAG_PRIMARY: u64 = 0x2000;
pub const FLAG_CONFIDENCE: u64 = 0x4000;
/// PT_TOUCH (POINTER_INPUT_TYPE).
pub const PT_TOUCH: u64 = 2;
/// The first pointer ID a contact gets (Windows gives the mouse 1).
const FIRST_POINTER: u32 = 2;

/// Where a contact's messages go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// A window's client area: WM_POINTER messages to it.
    Window(u32),
    /// The desktop's own parts: the primary contact is the left button.
    Shell,
    /// Nowhere (another contact outside a client area).
    Nowhere,
}

/// A contact the desktop follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Contact {
    /// The device's contact ID.
    pub contact: u32,
    /// Its pointer ID (GET_POINTERID_WPARAM).
    pub pointer: u32,
    pub primary: bool,
    pub target: Target,
    pub at: (i64, i64),
}

/// The contacts down and the counters the pointer IDs and frames come
/// from.
#[derive(Clone, Copy, Debug)]
pub struct Touches {
    pub down: [Option<Contact>; CONTACTS],
    next_pointer: u32,
    /// Each event a frame of its own (POINTER_INFO's frameId).
    frame: u32,
    /// Contacts ignored for want of room (the state dump).
    pub ignored: u64,
    /// Contacts that went down since boot (`touch_event` logs the
    /// first).
    pub downs: u64,
}

impl Touches {
    pub const NEW: Touches =
        Touches { down: [None; CONTACTS], next_pointer: 0, frame: 0, ignored: 0, downs: 0 };

    fn pointer_id(&mut self) -> u32 {
        // Pointer IDs are a WORD in wParam: from FIRST_POINTER, wrapping
        // past those in use.
        loop {
            let id = self.next_pointer.max(FIRST_POINTER);
            self.next_pointer = if id >= 0xffff { FIRST_POINTER } else { id + 1 };
            if !self.down.iter().flatten().any(|c| c.pointer == id) {
                return id;
            }
        }
    }
}

/// A pointer message's lParam: the screen point.
fn screen_lparam(x: i64, y: i64) -> u64 {
    u64::from(y as i16 as u16) << 16 | u64::from(x as i16 as u16)
}

impl Desktop {
    /// Device extent (0..=65535 each way) to the screen.
    pub fn to_screen(&self, x: u16, y: u16) -> (i64, i64) {
        let (w, h) = self.s.screen;
        let scale = |v: u16, n: i64| (i64::from(v) * (n - 1).max(0) + 32767) / 65535;
        (scale(x, w), scale(y, h))
    }

    /// The contacts down, for the state dump.
    pub fn touches(&self) -> Touches {
        self.touches
    }

    /// Touch contact `contact` went down, moved or lifted at screen
    /// point (x, y); the areas to redraw.
    pub fn touch(&mut self, contact: u32, x: i64, y: i64, phase: Phase) -> Vec<Rect> {
        if self.s.screen.0 == 0 {
            return Vec::new();
        }
        let (x, y) = (x.clamp(0, self.s.screen.0 - 1), y.clamp(0, self.s.screen.1 - 1));
        let slot = self.touches.down.iter().position(|c| c.is_some_and(|c| c.contact == contact));
        match (phase, slot) {
            (Phase::Down, None) => self.touch_down(contact, x, y),
            // A move of a contact never seen down (it went down past the
            // maximum) goes nowhere; a second down is a move.
            (Phase::Down | Phase::Move, Some(i)) => self.touch_move(i, x, y),
            (Phase::Up, Some(i)) => self.touch_up(i, x, y),
            (Phase::Move | Phase::Up, None) => Vec::new(),
        }
    }

    fn touch_down(&mut self, contact: u32, x: i64, y: i64) -> Vec<Rect> {
        let Some(free) = self.touches.down.iter().position(Option::is_none) else {
            self.touches.ignored += 1;
            return Vec::new();
        };
        let primary = self.touches.down.iter().all(Option::is_none);
        let hit = self.hit(x, y);
        let target = match hit {
            Hit::Client(id) if self.consent.is_none() && self.s.popup_grab.is_none() => {
                Target::Window(id)
            }
            _ if primary => Target::Shell,
            _ => Target::Nowhere,
        };
        let pointer = self.touches.pointer_id();
        let c = Contact { contact, pointer, primary, target, at: (x, y) };
        self.touches.down[free] = Some(c);
        self.touches.downs += 1;
        note_touch(&c, "down");
        match target {
            Target::Window(id) => {
                // As a click: the window comes to the top and is active
                // (a popup leaves the activation where it is).
                self.s.raise(id);
                if !self.s.window(id).is_some_and(|w| w.popup) {
                    self.s.activate(Some(id));
                }
                if primary {
                    self.move_cursor(x, y);
                }
                let flags = FLAG_NEW | FLAG_INRANGE | FLAG_INCONTACT | FLAG_FIRSTBUTTON;
                self.pointer_message(&c, WM_POINTERENTER, flags);
                self.pointer_message(&c, WM_POINTERDOWN, flags);
                self.refresh();
                core::mem::take(&mut self.s.damage)
            }
            Target::Shell => self.pointer_at(x, y, self.buttons | 1),
            Target::Nowhere => Vec::new(),
        }
    }

    fn touch_move(&mut self, i: usize, x: i64, y: i64) -> Vec<Rect> {
        let Some(c) = self.touches.down[i].as_mut() else { return Vec::new() };
        if c.at == (x, y) {
            return Vec::new();
        }
        c.at = (x, y);
        let c = *c;
        match c.target {
            Target::Window(_) => {
                if c.primary {
                    self.move_cursor(x, y);
                }
                let flags = FLAG_INRANGE | FLAG_INCONTACT | FLAG_FIRSTBUTTON;
                self.pointer_message(&c, WM_POINTERUPDATE, flags);
                core::mem::take(&mut self.s.damage)
            }
            Target::Shell => self.pointer_at(x, y, self.buttons | 1),
            Target::Nowhere => Vec::new(),
        }
    }

    fn touch_up(&mut self, i: usize, x: i64, y: i64) -> Vec<Rect> {
        let Some(mut c) = self.touches.down[i].take() else { return Vec::new() };
        c.at = (x, y);
        note_touch(&c, "up");
        match c.target {
            Target::Window(_) => {
                if c.primary {
                    self.move_cursor(x, y);
                }
                self.pointer_message(&c, WM_POINTERUP, 0);
                self.pointer_message(&c, WM_POINTERLEAVE, 0);
                core::mem::take(&mut self.s.damage)
            }
            Target::Shell => self.pointer_at(x, y, self.buttons & !1),
            Target::Nowhere => Vec::new(),
        }
    }

    /// Sends pointer message `message` for contact `c` to its window,
    /// with `flags` (and PRIMARY, CONFIDENCE as the contact is), the
    /// pointer type and a new frame beside it.
    fn pointer_message(&mut self, c: &Contact, message: u32, flags: u64) {
        let Target::Window(id) = c.target else { return };
        let flags = flags | FLAG_CONFIDENCE | if c.primary { FLAG_PRIMARY } else { 0 };
        self.touches.frame = self.touches.frame.wrapping_add(1);
        let extra = PT_TOUCH << 32 | u64::from(self.touches.frame);
        let wparam = flags << 16 | u64::from(c.pointer);
        self.s.send_extra(id, message, wparam, screen_lparam(c.at.0, c.at.1), extra);
    }

    /// The mouse pointer to (x, y), drawn there, no message sent: the
    /// primary contact moves it (Windows moves the cursor to a touch).
    fn move_cursor(&mut self, x: i64, y: i64) {
        let old = self.cursor_rect();
        self.pointer = (x, y);
        if old != self.cursor_rect() {
            self.s.add_damage(old);
            let c = self.cursor_rect();
            self.s.add_damage(c);
        }
    }
}

/// `events=window`: a contact down or lifted, where and to what (not its
/// moves).
fn note_touch(c: &Contact, what: &str) {
    crate::events::emit(
        crate::events::Category::Window,
        "touch",
        format_args!(
            r#""what":"{what}","contact":{},"pointer":{},"primary":{},"x":{},"y":{},"to":"{:?}""#,
            c.contact, c.pointer, c.primary, c.at.0, c.at.1, c.target
        ),
    );
}
