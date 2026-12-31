//! user32.dll with one window at a time on the monitor. A top-level window
//! that can be maximized (WS_MAXIMIZEBOX) always is, whatever size it asks
//! for. One that cannot has the size it asks for, as on Windows: such a
//! program draws that much and no more. If it has a sizing frame, its corner
//! is dragged to the monitor's edge (`grow`), and it answers with the size
//! it can fill. It stands in the middle, and the
//! rest of the monitor has a window's colour (`surround`). The menu bar is
//! the monitor's first row. Messages, painting, timers and the focus
//! are Windows'; keys and the pointer come from the console (`input`), and
//! the kernel draws (`gdi32`).

use crate::gdi32::{Block, GetSysColor, OPEN, POINTER, Rect, brush, screen, window_dc};
use crate::input::{Event, event};
use crate::object::{OBJECTS, Slot, Text};
use crate::string::bytes;
use crate::*;
use core::ptr::{null, null_mut};

/// What programs have of the monitor: its last row is the free RAM's.
pub const SCREEN: Rect = Rect::new(0, 0, 640, 464);

type Proc = Option<unsafe extern "system" fn(Handle, u32, usize, isize) -> isize>;

const WM_CREATE: u32 = 1;
const WM_DESTROY: u32 = 2;
const WM_MOVE: u32 = 3;
const WM_SIZE: u32 = 5;
const WM_ACTIVATE: u32 = 6;
const WM_SETFOCUS: u32 = 7;
const WM_KILLFOCUS: u32 = 8;
const WM_SETTEXT: u32 = 0xc;
const WM_PAINT: u32 = 0xf;
const WM_CLOSE: u32 = 0x10;
const WM_QUIT: u32 = 0x12;
const WM_ERASEBKGND: u32 = 0x14;
const WM_SHOWWINDOW: u32 = 0x18;
const WM_NCCREATE: u32 = 0x81;
const WM_NCDESTROY: u32 = 0x82;
const WM_NCLBUTTONDOWN: u32 = 0xa1;
const WM_KEYDOWN: u32 = 0x100;
const WM_KEYUP: u32 = 0x101;
const WM_CHAR: u32 = 0x102;
const WM_SYSKEYDOWN: u32 = 0x104;
const WM_SYSKEYUP: u32 = 0x105;
const WM_SYSCHAR: u32 = 0x106;
const WM_TIMER: u32 = 0x113;
const WM_MOUSEMOVE: u32 = 0x200;

const WS_CHILD: u32 = 0x4000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_MAXIMIZEBOX: u32 = 0x1_0000;
const CW_USEDEFAULT: i32 = i32::MIN;
const WS_THICKFRAME: u32 = 0x4_0000;
const WS_DISABLED: u32 = 0x800_0000;

const CLASSES: usize = 6;
const EXTRA: usize = 8;
const QUEUE: usize = 32;
const TIMERS: usize = 8;
/// How long a lone ESC waits for the rest of a key (100 ns).
const PATIENCE: i64 = 200_000;

#[derive(Clone, Copy)]
struct Class {
    name: [u8; 40],
    proc: Proc,
    background: Handle,
}

pub struct Window {
    proc: Proc,
    background: Handle,
    parent: Handle,
    pub style: u32,
    ex_style: u32,
    instance: usize,
    id: usize,
    user: usize,
    extra: [usize; EXTRA],
    pub menu: Handle,
    pub text: Text,
    /// In the parent's client area, or on the screen.
    rect: Rect,
    /// What is to be painted, of the client area.
    invalid: Rect,
    erase: bool,
    shown: bool,
    destroyed: bool,
}

#[derive(Clone, Copy)]
struct Message {
    window: Handle,
    message: u32,
    w: usize,
    l: isize,
    /// WM_KEYDOWN's character, for TranslateMessage.
    char: u32,
}

/// MSG.
#[repr(C)]
pub struct Msg {
    window: Handle,
    message: u32,
    w: usize,
    l: isize,
    time: u32,
    at: [i32; 2],
}

#[derive(Clone, Copy)]
struct Timer {
    window: Handle,
    id: usize,
    proc: usize,
    every: i64,
    due: i64,
}

/// All of the windows' state, on the heap once a program needs it.
pub struct Gui {
    pub objects: [Slot; OBJECTS],
    classes: [Class; CLASSES],
    queue: [Message; QUEUE],
    first: usize,
    count: usize,
    quit: Option<i32>,
    timers: [Timer; TIMERS],
    typed: [u8; 64],
    typed_len: usize,
    focus: Handle,
    capture: Handle,
    pointer: (i32, i32),
    /// MK_LBUTTON, MK_RBUTTON, MK_MBUTTON.
    buttons: usize,
    /// The modifiers of the last key: Shift, Control, Alt.
    with: [bool; 3],
    /// The last key's character, for TranslateMessage.
    char: u32,
    closed: bool,
    /// Within `grow`.
    growing: bool,
}

/// The state; the first call opens the monitor.
pub fn gui() -> *mut Gui {
    // SAFETY: the state's word; zeros are a `Gui` without anything: null
    // handles, empty slots and None.
    unsafe {
        let at = (*state()).gui;
        if !at.is_null() {
            return at;
        }
        let at = heap::HeapAlloc(1, 8, size_of::<Gui>()).cast::<Gui>();
        if at.is_null() {
            missing("user32.dll: no memory for windows");
            misc::ExitProcess(0xc000_0017);
        }
        (*at).quit = None;
        (*state()).gui = at;
        let mut block: Block = [0; 18];
        if !gdi32::gui(OPEN, &mut block, null(), 0) {
            misc::ExitProcess(0xc000_00bb); // the kernel said why
        }
        at
    }
}

/// The state, for one look or one change.
fn g() -> &'static mut Gui {
    // SAFETY: one thread has windows; no borrow is held over a call of the
    // program's.
    unsafe { &mut *gui() }
}

fn now() -> i64 {
    let mut now = 0;
    // SAFETY: our word.
    unsafe { nt::query_counter(&mut now, null_mut()) };
    now
}

// --- Classes and windows ----------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn RegisterClassA(class: *const u8) -> u16 {
    // SAFETY: the caller's WNDCLASSA.
    let (proc, extra, background, name) = unsafe {
        (
            class.add(8).cast::<Proc>().read_unaligned(),
            class.add(20).cast::<i32>().read_unaligned(),
            class.add(48).cast::<Handle>().read_unaligned(),
            bytes(class.add(64).cast::<*const u8>().read_unaligned()),
        )
    };
    if name.is_empty() || name.len() >= 40 || extra as usize > 8 * EXTRA {
        missing("user32.dll!RegisterClassA: such a name, or so many extra bytes");
        return 0;
    }
    if find_class(name).is_some() {
        set_error(1410); // ERROR_CLASS_ALREADY_EXISTS
        return 0;
    }
    let Some(n) = g().classes.iter().position(|c| c.name[0] == 0) else {
        missing("user32.dll!RegisterClassA: more than 6 classes");
        return 0;
    };
    let mut class = Class { name: [0; 40], proc, background };
    class.name[..name.len()].copy_from_slice(name);
    g().classes[n] = class;
    0xc000 + n as u16
}

fn find_class(name: &[u8]) -> Option<Class> {
    let same =
        |c: &&Class| c.name[..name.len()].eq_ignore_ascii_case(name) && c.name[name.len()] == 0;
    if name.is_empty() || name.len() >= 40 {
        return None;
    }
    g().classes.iter().find(same).copied()
}

/// Windows' own classes.
fn system_class(name: &[u8]) -> Option<Class> {
    let (proc, background): (Proc, Handle) = match name {
        n if n.eq_ignore_ascii_case(b"msctls_statusbar32") => (Some(status_bar), 16),
        n if n.eq_ignore_ascii_case(b"static") => (Some(static_text), 16),
        _ => return None,
    };
    Some(Class { name: [0; 40], proc, background })
}

/// Where a top-level window of that size stands: at whole characters of the
/// monitor's font, so that a bitmap's tiles can be the screen's. None is
/// larger than the monitor (Windows' largest tracking size).
fn frame(style: u32, (width, height): (i32, i32)) -> Rect {
    if style & WS_MAXIMIZEBOX != 0 {
        return SCREEN;
    }
    let (width, height) = (width.clamp(0, SCREEN.right), height.clamp(0, SCREEN.bottom));
    let left = (SCREEN.right - width) / 2 & !7;
    Rect::new(left, 0, left + width, height)
}

/// The monitor around a top-level window, in a window's colour.
fn surround(r: Rect) {
    let dc = screen((0, 0), SCREEN);
    let face = GetSysColor(15) as i32;
    dc.fill(Rect::new(0, 0, r.left, SCREEN.bottom), face);
    dc.fill(Rect::new(r.right, 0, SCREEN.right, SCREEN.bottom), face);
    dc.fill(Rect::new(r.left, r.bottom, r.right, SCREEN.bottom), face);
}

/// A window's client area on the screen.
fn client(h: Handle) -> Rect {
    let Some(w) = object::<Window>(h) else { return Rect::default() };
    if w.style & WS_CHILD != 0 {
        let parent = client(w.parent);
        return w.rect.moved((parent.left, parent.top));
    }
    let bar = if w.menu != 0 { menu::BAR } else { 0 };
    Rect::new(w.rect.left, w.rect.top + bar, w.rect.right, w.rect.bottom)
}

/// The same, from its own corner.
fn area(h: Handle) -> Rect {
    let r = client(h);
    r.moved((-r.left, -r.top))
}

fn is_visible(h: Handle) -> bool {
    let mut h = h;
    while let Some(w) = object::<Window>(h) {
        if w.style & WS_VISIBLE == 0 {
            return false;
        }
        if w.style & WS_CHILD == 0 {
            return true;
        }
        h = w.parent;
    }
    false
}

fn children(h: Handle) -> impl DoubleEndedIterator<Item = Handle> {
    all::<Window>().filter(move |&c| {
        object::<Window>(c).is_some_and(|w| w.parent == h && w.style & WS_CHILD != 0)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateWindowExA(
    ex_style: u32,
    class: *const u8,
    name: *const u8,
    style: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    parent: Handle,
    menu: Handle,
    instance: usize,
    parameter: *const u8,
) -> Handle {
    if class as usize <= 0xffff {
        missing("user32.dll!CreateWindowExA: a class by its atom");
        return 0;
    }
    // SAFETY: the caller's strings.
    let (class_name, text) = unsafe { (bytes(class), bytes(name)) };
    let Some(class_of) = find_class(class_name).or_else(|| system_class(class_name)) else {
        let known = [&b"BUTTON"[..], b"EDIT", b"COMBOBOX", b"LISTBOX", b"SCROLLBAR"];
        if known.iter().any(|k| k.eq_ignore_ascii_case(class_name)) {
            missing("user32.dll!CreateWindowExA: this control");
        }
        set_error(1407); // ERROR_CANNOT_FIND_WND_CLASS
        return 0;
    };
    let child = style & WS_CHILD != 0;
    let rect = if child {
        Rect::new(x, y, x.saturating_add(width.max(0)), y.saturating_add(height.max(0)))
    } else {
        let size = if width == CW_USEDEFAULT { (i32::MAX, i32::MAX) } else { (width, height) };
        frame(style, size)
    };
    let h = insert(Window {
        proc: class_of.proc,
        background: class_of.background,
        parent,
        style: style & !WS_VISIBLE,
        ex_style,
        instance,
        id: if child { menu } else { 0 },
        user: 0,
        extra: [0; EXTRA],
        menu: if child { 0 } else { menu },
        text: Text::new(text),
        rect,
        invalid: Rect::default(),
        erase: false,
        shown: false,
        destroyed: false,
    });
    if h == 0 {
        return 0;
    }
    /// CREATESTRUCTA.
    #[repr(C)]
    struct Create(*const u8, usize, Handle, Handle, [i32; 4], u32, *const u8, *const u8, u32);
    let place = [rect.bottom - rect.top, rect.right - rect.left, rect.top, rect.left];
    let create = Create(parameter, instance, menu, parent, place, style, name, class, ex_style);
    let l = (&raw const create) as isize;
    if SendMessageA(h, WM_NCCREATE, 0, l) == 0 {
        delete::<Window>(h);
        return 0;
    }
    if SendMessageA(h, WM_CREATE, 0, l) == -1 {
        DestroyWindow(h);
        return 0;
    }
    if style & WS_VISIBLE != 0 {
        ShowWindow(h, 1);
    }
    if object::<Window>(h).is_some() { h } else { 0 }
}

/// The window and its children go, the parents' messages first.
#[unsafe(no_mangle)]
pub extern "system" fn DestroyWindow(h: Handle) -> Bool {
    let Some(w) = object::<Window>(h).filter(|w| !w.destroyed) else { return fail(1400) };
    w.destroyed = true;
    let (top, behind) = (w.style & WS_CHILD == 0, w.parent);
    let below = if top { None } else { Some(client(h)) };
    SendMessageA(h, WM_DESTROY, 0, 0);
    while let Some(child) = children(h).find(|&c| object::<Window>(c).is_some_and(|w| !w.destroyed))
    {
        DestroyWindow(child);
    }
    SendMessageA(h, WM_NCDESTROY, 0, 0);
    let g = g();
    g.timers.iter_mut().filter(|t| t.window == h).for_each(|t| t.every = 0);
    if g.focus == h {
        g.focus = 0;
    }
    if g.capture == h {
        g.capture = 0;
    }
    if let Some(w) = object::<Window>(h) {
        delete::<menu::Menu>(w.menu);
    }
    delete::<Window>(h);
    if let Some(r) = below {
        let parent = client(behind);
        invalidate(behind, r.moved((-parent.left, -parent.top)), true);
    }
    TRUE
}

/// Drags a window's corner as far as the monitor goes, as a person would:
/// WM_SIZING lets the program change the size to one it likes. The mouse
/// moves on after the size has come to rest, so a program may place what is
/// in the window by the size the last message left (Mines does).
fn grow(h: Handle) {
    const WM_SIZING: u32 = 0x214;
    const WM_ENTERSIZEMOVE: u32 = 0x231;
    const WM_EXITSIZEMOVE: u32 = 0x232;
    const WMSZ_BOTTOMRIGHT: usize = 8;
    let sizes =
        |w: &&mut Window| w.style & (WS_CHILD | WS_MAXIMIZEBOX | WS_THICKFRAME) == WS_THICKFRAME;
    if g().growing || object::<Window>(h).filter(sizes).is_none() {
        return;
    }
    g().growing = true;
    SendMessageA(h, WM_ENTERSIZEMOVE, 0, 0);
    for _ in 0..8 {
        let mut r = SCREEN;
        SendMessageA(h, WM_SIZING, WMSZ_BOTTOMRIGHT, (&raw mut r) as isize);
        let before = object::<Window>(h).map(|w| w.rect);
        let size = (r.right.saturating_sub(r.left), r.bottom.saturating_sub(r.top));
        SetWindowPos(h, 0, 0, 0, size.0, size.1, 4);
        if object::<Window>(h).map(|w| w.rect) == before {
            break;
        }
    }
    SendMessageA(h, WM_EXITSIZEMOVE, 0, 0);
    g().growing = false;
}

/// WM_SIZE, with SIZE_MAXIMIZED for a window that fills the monitor.
fn sized(h: Handle) {
    let r = area(h);
    let maximized = object::<Window>(h)
        .is_some_and(|w| w.style & (WS_CHILD | WS_MAXIMIZEBOX) == WS_MAXIMIZEBOX);
    let l = (r.right & 0xffff | r.bottom << 16) as isize;
    SendMessageA(h, WM_SIZE, 2 * usize::from(maximized), l);
}

#[unsafe(no_mangle)]
pub extern "system" fn ShowWindow(h: Handle, how: i32) -> Bool {
    let Some(w) = object::<Window>(h) else { return fail(1400) };
    let (before, show) = (w.style & WS_VISIBLE != 0, how != 0);
    if before == show {
        return before.into();
    }
    w.style ^= WS_VISIBLE;
    let first = !core::mem::replace(&mut w.shown, true);
    let top = w.style & WS_CHILD == 0;
    SendMessageA(h, WM_SHOWWINDOW, show.into(), 0);
    if !show {
        let parent = object::<Window>(h).map_or(0, |w| w.parent);
        invalidate(parent, area(parent), true);
        return before.into();
    }
    if top {
        SendMessageA(h, WM_ACTIVATE, 1, 0);
        SetFocus(h);
        grow(h);
        surround(client(h));
        DrawMenuBar(h);
    }
    if first {
        sized(h);
        let r = object::<Window>(h).map_or(Rect::default(), |w| w.rect);
        SendMessageA(h, WM_MOVE, 0, (r.left & 0xffff | r.top << 16) as isize);
    }
    invalidate(h, area(h), true);
    before.into()
}

#[unsafe(no_mangle)]
pub extern "system" fn SetFocus(h: Handle) -> Handle {
    let old = core::mem::replace(&mut g().focus, h);
    if old != h {
        SendMessageA(old, WM_KILLFOCUS, h, 0);
        SendMessageA(h, WM_SETFOCUS, old, 0);
    }
    old
}

#[unsafe(no_mangle)]
pub extern "system" fn SetForegroundWindow(h: Handle) -> Bool {
    object::<Window>(h).is_some().into()
}

/// A child goes where it is told; a top-level window has its place from its
/// size (`frame`).
#[unsafe(no_mangle)]
pub extern "system" fn SetWindowPos(
    h: Handle,
    _after: Handle,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    flags: u32,
) -> Bool {
    let Some(w) = object::<Window>(h) else { return fail(1400) };
    let (old, child) = (w.rect, w.style & WS_CHILD != 0);
    let mut size = (width.max(0), height.max(0));
    if flags & 1 != 0 {
        size = (old.right - old.left, old.bottom - old.top);
    }
    let at = if flags & 2 != 0 { (old.left, old.top) } else { (x, y) };
    let new = Rect::new(at.0, at.1, at.0.saturating_add(size.0), at.1.saturating_add(size.1));
    w.rect = if child { new } else { frame(w.style, size) };
    let new = w.rect;
    if new != old {
        let parent = w.parent;
        sized(h);
        if child {
            invalidate(parent, old, true);
            invalidate(parent, new, true);
        } else if is_visible(h) {
            surround(client(h));
            DrawMenuBar(h);
            invalidate(h, area(h), true);
            grow(h);
        }
    }
    if flags & 0xc0 != 0 {
        ShowWindow(h, (flags & 0x40 != 0).into());
    }
    TRUE
}

/// SAFETY: `out` is the caller's RECT.
unsafe fn tell(h: Handle, out: *mut Rect, r: impl Fn() -> Rect) -> Bool {
    if object::<Window>(h).is_none() {
        return fail(1400); // ERROR_INVALID_WINDOW_HANDLE
    }
    // SAFETY: above.
    unsafe { out.write_unaligned(r()) };
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetClientRect(h: Handle, out: *mut Rect) -> Bool {
    // SAFETY: the caller's RECT.
    unsafe { tell(h, out, || area(h)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetWindowRect(h: Handle, out: *mut Rect) -> Bool {
    let top = object::<Window>(h).is_some_and(|w| w.style & WS_CHILD == 0);
    // SAFETY: the caller's RECT.
    unsafe {
        tell(h, out, || match object::<Window>(h) {
            Some(w) if top => w.rect,
            _ => client(h),
        })
    }
}

/// A window has no frame here: only its menu bar is more than the client
/// area.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AdjustWindowRectEx(
    r: *mut Rect,
    style: u32,
    menu: Bool,
    _ex_style: u32,
) -> Bool {
    if menu != 0 && style & WS_CHILD == 0 {
        // SAFETY: the caller's RECT.
        unsafe { (*r).top -= menu::BAR };
    }
    TRUE
}

/// The place of a window's long: its own, or one of the extra bytes.
fn long(h: Handle, n: i32) -> Option<*mut usize> {
    let w = object::<Window>(h)?;
    Some(match n {
        -4 => (&raw mut w.proc).cast(),
        -21 => &raw mut w.user,
        -12 => &raw mut w.id,
        -6 => &raw mut w.instance,
        -8 => &raw mut w.parent,
        _ if n >= 0 && n % 8 == 0 => w.extra.get_mut(n as usize / 8)?,
        _ => return None,
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn GetWindowLongPtrA(h: Handle, n: i32) -> usize {
    match (n, object::<Window>(h)) {
        (-16, Some(w)) => w.style as usize,
        (-20, Some(w)) => w.ex_style as usize,
        _ => match long(h, n) {
            // SAFETY: a word of the window's.
            Some(at) => unsafe { at.read() },
            None => fail(1413) as usize, // ERROR_INVALID_INDEX
        },
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn SetWindowLongPtrA(h: Handle, n: i32, value: usize) -> usize {
    match (n, object::<Window>(h)) {
        (-16, Some(w)) => core::mem::replace(&mut w.style, value as u32) as usize,
        (-20, Some(w)) => core::mem::replace(&mut w.ex_style, value as u32) as usize,
        _ => match long(h, n) {
            // SAFETY: a word of the window's; the procedure's is the
            // caller's function.
            Some(at) => unsafe { at.replace(value) },
            None => fail(1413) as usize,
        },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SetWindowTextA(h: Handle, text: *const u8) -> Bool {
    (SendMessageA(h, WM_SETTEXT, 0, text as isize) != 0).into()
}

#[unsafe(no_mangle)]
pub extern "system" fn EnableWindow(h: Handle, on: Bool) -> Bool {
    let Some(w) = object::<Window>(h) else { return fail(1400) };
    let before = w.style & WS_DISABLED;
    w.style = w.style & !WS_DISABLED | if on == 0 { WS_DISABLED } else { 0 };
    if before != w.style & WS_DISABLED {
        invalidate(h, area(h), true);
    }
    (before != 0).into()
}

#[unsafe(no_mangle)]
pub extern "system" fn GetMenu(h: Handle) -> Handle {
    object::<Window>(h).map_or(0, |w| w.menu)
}

#[unsafe(no_mangle)]
pub extern "system" fn SetMenu(h: Handle, menu: Handle) -> Bool {
    let Some(w) = object::<Window>(h).filter(|w| w.style & WS_CHILD == 0) else {
        return fail(1400);
    };
    let old = core::mem::replace(&mut w.menu, menu);
    if (old != 0) != (menu != 0) && is_visible(h) {
        sized(h);
        invalidate(h, area(h), true);
    }
    DrawMenuBar(h)
}

#[unsafe(no_mangle)]
pub extern "system" fn DrawMenuBar(h: Handle) -> Bool {
    let Some(w) = object::<Window>(h) else { return fail(1400) };
    if w.menu != 0 && is_visible(h) {
        menu::draw(w);
    }
    TRUE
}

// --- Painting -----------------------------------------------------------------------

/// A part of a window, and of its children there, is to be painted.
fn invalidate(h: Handle, r: Rect, erase: bool) {
    let r = r.and(&area(h));
    if r.is_empty() || !is_visible(h) {
        return;
    }
    let Some(w) = object::<Window>(h) else { return };
    w.invalid = w.invalid.or(&r);
    w.erase |= erase;
    for child in children(h) {
        let at = object::<Window>(child).map_or((0, 0), |w| (w.rect.left, w.rect.top));
        invalidate(child, r.moved((-at.0, -at.1)), true);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn InvalidateRect(h: Handle, r: *const Rect, erase: Bool) -> Bool {
    if object::<Window>(h).is_none() {
        missing("user32.dll!InvalidateRect: every window's");
        return fail(1400);
    }
    // SAFETY: the caller's RECT.
    let r = if r.is_null() { area(h) } else { unsafe { r.read_unaligned() } };
    invalidate(h, r, erase != 0);
    TRUE
}

/// The drawing of a window: what shows of it.
fn visible(h: Handle) -> Rect {
    let mut r = client(h).and(&SCREEN);
    if !is_visible(h) {
        return Rect::default();
    }
    let mut up = h;
    while let Some(w) = object::<Window>(up).filter(|w| w.style & WS_CHILD != 0) {
        up = w.parent;
        r = r.and(&client(up));
    }
    r
}

#[unsafe(no_mangle)]
pub extern "system" fn GetDC(h: Handle) -> Handle {
    if h == 0 {
        return window_dc((0, 0), SCREEN);
    }
    let r = client(h);
    window_dc((r.left, r.top), visible(h))
}

#[unsafe(no_mangle)]
pub extern "system" fn ReleaseDC(_: Handle, dc: Handle) -> i32 {
    gdi32::DeleteDC(dc)
}

/// PAINTSTRUCT.
#[repr(C)]
pub struct Paint {
    dc: Handle,
    erase: Bool,
    r: Rect,
    rest: [u32; 10],
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn BeginPaint(h: Handle, out: *mut Paint) -> Handle {
    let Some(w) = object::<Window>(h) else { return 0 };
    let r = core::mem::take(&mut w.invalid);
    let erase = core::mem::replace(&mut w.erase, false);
    let at = client(h);
    let clip = r.moved((at.left, at.top)).and(&visible(h));
    let dc = window_dc((at.left, at.top), clip);
    let left = erase && SendMessageA(h, WM_ERASEBKGND, dc, 0) == 0;
    // SAFETY: the caller's PAINTSTRUCT.
    unsafe { out.write_unaligned(Paint { dc, erase: left.into(), r, rest: [0; 10] }) };
    dc
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn EndPaint(_: Handle, paint: *const Paint) -> Bool {
    // SAFETY: the caller's PAINTSTRUCT.
    gdi32::DeleteDC(unsafe { (*paint).dc });
    TRUE
}

// --- Messages -----------------------------------------------------------------------

/// The window's procedure, called.
#[unsafe(no_mangle)]
pub extern "system" fn SendMessageA(h: Handle, message: u32, w: usize, l: isize) -> isize {
    let Some(proc) = object::<Window>(h).and_then(|w| w.proc) else {
        set_error(1400);
        return 0;
    };
    // SAFETY: the program's procedure, or one of this file's.
    unsafe { proc(h, message, w, l) }
}

fn post(window: Handle, message: u32, w: usize, l: isize, char: u32) -> bool {
    let g = g();
    if g.count == QUEUE {
        missing("user32.dll: more than 32 messages that wait");
        return false;
    }
    g.queue[(g.first + g.count) % QUEUE] = Message { window, message, w, l, char };
    g.count += 1;
    true
}

#[unsafe(no_mangle)]
pub extern "system" fn PostQuitMessage(code: i32) {
    g().quit = Some(code);
}

fn timer(g: &mut Gui, now: i64) -> Option<Message> {
    let t = g.timers.iter_mut().find(|t| t.every != 0 && t.due <= now)?;
    // Late ticks are one tick.
    t.due = now + t.every;
    Some(Message { window: t.window, message: WM_TIMER, w: t.id, l: t.proc as isize, char: 0 })
}

/// The next message; it waits for one.
fn next() -> Message {
    let mut waited = false;
    loop {
        let g = g();
        if g.count > 0 {
            let m = g.queue[g.first];
            (g.first, g.count) = ((g.first + 1) % QUEUE, g.count - 1);
            if m.window == 0 || object::<Window>(m.window).is_some() {
                return m;
            }
            continue;
        }
        if let Some(code) = g.quit.take() {
            return Message { window: 0, message: WM_QUIT, w: code as usize, l: 0, char: 0 };
        }
        if let Some((event, n)) = event(&g.typed[..g.typed_len], waited) {
            g.typed.copy_within(n..g.typed_len, 0);
            g.typed_len -= n;
            happened(event);
            continue;
        }
        let part = g.typed_len > 0;
        if type_more(0) {
            continue;
        }
        let paint = |&h: &Handle| object::<Window>(h).is_some_and(|w| !w.invalid.is_empty());
        if let Some(window) = all::<Window>().find(paint) {
            return Message { window, message: WM_PAINT, w: 0, l: 0, char: 0 };
        }
        let now = now();
        if let Some(m) = timer(g, now) {
            return m;
        }
        let due = g.timers.iter().filter(|t| t.every != 0).map(|t| t.due - now).min();
        let due = if part { due.unwrap_or(PATIENCE).min(PATIENCE) } else { due.unwrap_or(-1) };
        waited = !type_more(due) && part;
    }
}

/// Reads what the console has within `wait` (100 ns; negative: ever).
/// Without a console any more the windows are closed.
fn type_more(wait: i64) -> bool {
    let g = g();
    let input = console::GetStdHandle(10u32.wrapping_neg());
    let until = -wait;
    let until = if wait < 0 { null() } else { &raw const until };
    let mut iosb = nt::Iosb::default();
    // SAFETY: our numbers and buffer.
    let status = unsafe {
        if nt::wait(input, 0, until) != 0 {
            return false;
        }
        let to = g.typed.as_mut_ptr().add(g.typed_len);
        let room = (g.typed.len() - g.typed_len) as u32;
        nt::read_file(input, 0, 0, 0, &mut iosb, to, room, null(), null())
    };
    let n = if status >> 31 == 0 { iosb.information.min(g.typed.len() - g.typed_len) } else { 0 };
    g.typed_len += n;
    if n == 0 {
        if g.closed {
            misc::ExitProcess(1); // it would not close
        }
        g.closed = true;
        all::<Window>()
            .filter(|&h| object::<Window>(h).is_some_and(|w| w.style & WS_CHILD == 0))
            .for_each(|h| _ = post(h, WM_CLOSE, 0, 0, 0));
    }
    true
}

/// The window at a place of the screen, and whether on its menu bar.
fn at(p: (i32, i32)) -> (Handle, bool) {
    let top = |&h: &Handle| object::<Window>(h).is_some_and(|w| w.style & WS_CHILD == 0);
    let Some(mut h) = all::<Window>().rev().filter(top).find(|&h| is_visible(h)) else {
        return (0, false);
    };
    if !client(h).has(p) {
        return (h, true);
    }
    while let Some(c) = children(h).rev().find(|&c| is_visible(c) && client(c).has(p)) {
        // HTTRANSPARENT: what only shows something lets the pointer through.
        if SendMessageA(c, 0x84, 0, 0) == -1 {
            break;
        }
        h = c;
    }
    (h, false)
}

/// Posts the messages of a key or of the pointer.
fn happened(event: Event) {
    let g = g();
    match event {
        Event::Nothing => {}
        Event::Key { code, char, extended, shift, alt, control } => {
            g.with = [shift, control, alt];
            let system = alt && !control;
            let (down, up) =
                if system { (WM_SYSKEYDOWN, WM_SYSKEYUP) } else { (WM_KEYDOWN, WM_KEYUP) };
            let l = 1 | isize::from(extended) << 24 | isize::from(alt) << 29;
            let focus = g.focus;
            post(focus, down, code.into(), l, char);
            post(focus, up, code.into(), l | 3 << 30, 0);
        }
        Event::Pointer { buttons, x, y, pressed } => {
            let p = (x.clamp(0, SCREEN.right - 1), y.clamp(0, SCREEN.bottom + 15));
            g.pointer = p;
            let mut block: Block = [0; 18];
            (block[0], block[1]) = p;
            gdi32::gui(POINTER, &mut block, null(), 0);
            let (mut message, mask) = match buttons & 0x63 {
                0 => (0x201, 1),
                1 => (0x207, 0x10),
                2 => (0x204, 2),
                n if n & 0x40 != 0 => return missing("user32.dll: the wheel"),
                _ => (WM_MOUSEMOVE, 0),
            };
            if message != WM_MOUSEMOVE {
                g.buttons = g.buttons & !mask | if pressed { mask } else { 0 };
                message += u32::from(!pressed);
            }
            let with = 4 * usize::from(buttons & 4 != 0) + 8 * usize::from(buttons & 16 != 0);
            let (mut window, mut bar) = at(p);
            if g.capture != 0 {
                (window, bar) = (g.capture, false);
            }
            if bar {
                if message == 0x201 {
                    post(window, WM_NCLBUTTONDOWN, 5, (p.0 | p.1 << 16) as isize, 0); // HTMENU
                }
                return;
            }
            let r = client(window);
            let l = ((p.0 - r.left) & 0xffff | (p.1 - r.top) << 16) as isize;
            post(window, message, g.buttons | with, l, 0);
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetMessageA(
    out: *mut Msg,
    window: Handle,
    first: u32,
    last: u32,
) -> Bool {
    if window != 0 || first != 0 || last != 0 {
        missing("user32.dll!GetMessageA: only some messages");
    }
    let m = next();
    let g = g();
    g.char = m.char;
    let at = [g.pointer.0, g.pointer.1];
    let (window, message) = (m.window, m.message);
    let time = (now() / 10_000) as u32;
    // SAFETY: the caller's MSG.
    unsafe { out.write_unaligned(Msg { window, message, w: m.w, l: m.l, time, at }) };
    (message != WM_QUIT).into()
}

/// A key's character comes right after the key.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn TranslateMessage(m: *const Msg) -> Bool {
    // SAFETY: the caller's MSG.
    let (window, message, l) = unsafe { ((*m).window, (*m).message, (*m).l) };
    if !matches!(message, WM_KEYDOWN | WM_SYSKEYDOWN) {
        return FALSE;
    }
    let g = g();
    let char = core::mem::take(&mut g.char);
    if char != 0 && g.count < QUEUE {
        let message = if message == WM_KEYDOWN { WM_CHAR } else { WM_SYSCHAR };
        (g.first, g.count) = ((g.first + QUEUE - 1) % QUEUE, g.count + 1);
        // (Beyond Latin 1 a narrow program has no character for it.)
        let char = if char < 256 { char as usize } else { 0x3f };
        g.queue[g.first] = Message { window, message, w: char, l, char: 0 };
    }
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn DispatchMessageA(m: *const Msg) -> isize {
    // SAFETY: the caller's MSG; a timer's procedure is the program's.
    unsafe {
        let m = m.read_unaligned();
        if m.message == WM_TIMER && m.l != 0 {
            let proc: extern "system" fn(Handle, u32, usize, u32) = core::mem::transmute(m.l);
            proc(m.window, m.message, m.w, m.time);
            return 0;
        }
        SendMessageA(m.window, m.message, m.w, m.l)
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn DefWindowProcA(h: Handle, message: u32, w: usize, l: isize) -> isize {
    let Some(window) = object::<Window>(h) else { return 0 };
    match message {
        WM_NCCREATE | 0x84 => 1, // HTCLIENT
        WM_SETTEXT => {
            // SAFETY: the sender's string.
            window.text = Text::new(unsafe { bytes(l as *const u8) });
            DrawMenuBar(h);
            1
        }
        WM_PAINT => {
            let mut paint = Paint { dc: 0, erase: 0, r: Rect::default(), rest: [0; 10] };
            // SAFETY: our PAINTSTRUCT.
            unsafe {
                BeginPaint(h, &mut paint);
                EndPaint(h, &paint);
            }
            0
        }
        WM_ERASEBKGND => {
            let Some(colour) = brush(window.background) else { return 0 };
            object::<gdi32::Dc>(w).map(|dc| dc.fill(area(h), colour));
            1
        }
        WM_CLOSE => {
            DestroyWindow(h);
            0
        }
        WM_SYSCHAR | WM_NCLBUTTONDOWN if window.menu != 0 => {
            missing("user32.dll: opening a menu");
            0
        }
        _ => 0,
    }
}

// --- Timers, the pointer and keys ------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "system" fn SetTimer(window: Handle, id: usize, ms: u32, proc: usize) -> usize {
    let timers = &mut g().timers;
    let same = timers.iter().position(|t| t.every != 0 && t.window == window && t.id == id);
    let Some(n) = same.or_else(|| timers.iter().position(|t| t.every == 0)) else {
        missing("user32.dll!SetTimer: more than 8 timers");
        return 0;
    };
    let id = if window == 0 && same.is_none() { n + 1 } else { id };
    // USER_TIMER_MINIMUM is 10 ms.
    let every = i64::from(ms.max(10)) * 10_000;
    timers[n] = Timer { window, id, proc, every, due: now() + every };
    if window == 0 { id } else { id.max(1) }
}

#[unsafe(no_mangle)]
pub extern "system" fn KillTimer(window: Handle, id: usize) -> Bool {
    let mut timers = g().timers.iter_mut();
    let Some(t) = timers.find(|t| t.every != 0 && t.window == window && t.id == id) else {
        return fail(ERROR_INVALID_PARAMETER);
    };
    t.every = 0;
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn SetCapture(h: Handle) -> Handle {
    core::mem::replace(&mut g().capture, h)
}

#[unsafe(no_mangle)]
pub extern "system" fn ReleaseCapture() -> Bool {
    g().capture = 0;
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetKeyboardState(out: *mut u8) -> Bool {
    // SAFETY: the caller's 256 bytes.
    unsafe {
        out.write_bytes(0, 256);
        for (n, on) in g().with.into_iter().enumerate() {
            out.add(0x10 + n).write(if on { 0x80 } else { 0 });
        }
    }
    TRUE
}

/// Icons and pointers are not drawn: a handle that is one.
#[unsafe(no_mangle)]
pub extern "system" fn LoadIconA(_: usize, _: *const u8) -> Handle {
    0x7f01
}

#[unsafe(no_mangle)]
pub extern "system" fn LoadCursorA(_: usize, _: *const u8) -> Handle {
    0x7f01
}

/// (The board has no speaker.)
#[unsafe(no_mangle)]
pub extern "system" fn MessageBeep(_: u32) -> Bool {
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SystemParametersInfoA(
    what: u32,
    _: u32,
    out: *mut Rect,
    _: u32,
) -> Bool {
    if what != 0x30 {
        missing("user32.dll!SystemParametersInfoA: but SPI_GETWORKAREA");
        return fail(ERROR_INVALID_PARAMETER);
    }
    // SAFETY: the caller's RECT.
    unsafe { out.write_unaligned(SCREEN) };
    TRUE
}

// --- Rectangles ------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SetRect(out: *mut Rect, l: i32, t: i32, r: i32, b: i32) -> Bool {
    // SAFETY: the caller's RECT.
    unsafe { out.write_unaligned(Rect::new(l, t, r, b)) };
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn OffsetRect(r: *mut Rect, x: i32, y: i32) -> Bool {
    // SAFETY: the caller's RECT.
    unsafe { r.write_unaligned(r.read_unaligned().moved((x, y))) };
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn IntersectRect(
    out: *mut Rect,
    a: *const Rect,
    b: *const Rect,
) -> Bool {
    // SAFETY: the caller's RECTs.
    unsafe {
        let r = a.read_unaligned().and(&b.read_unaligned());
        out.write_unaligned(r);
        (!r.is_empty()).into()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn UnionRect(out: *mut Rect, a: *const Rect, b: *const Rect) -> Bool {
    // SAFETY: the caller's RECTs.
    unsafe {
        let r = a.read_unaligned().or(&b.read_unaligned());
        out.write_unaligned(r);
        (!r.is_empty()).into()
    }
}

// --- Controls ---------------------------------------------------------------------------

/// A line of text on the window's background.
fn line(h: Handle, w: &Window) {
    let r = client(h);
    let dc = screen((r.left, r.top), visible(h));
    let face = GetSysColor(15) as i32;
    dc.fill(area(h), face);
    dc.text((0, 0), w.text.get(), 0, face);
}

/// A control that shows its text, and lets the pointer through.
fn shows(h: Handle, message: u32, w: usize, l: isize) -> isize {
    let Some(window) = object::<Window>(h) else { return 0 };
    match message {
        0x84 => -1,
        WM_PAINT => {
            window.invalid = Rect::default();
            window.erase = false;
            line(h, window);
            0
        }
        WM_SETTEXT => {
            // SAFETY: the sender's string.
            window.text = Text::new(unsafe { bytes(l as *const u8) });
            invalidate(h, area(h), true);
            1
        }
        _ => DefWindowProcA(h, message, w, l),
    }
}

unsafe extern "system" fn static_text(h: Handle, message: u32, w: usize, l: isize) -> isize {
    shows(h, message, w, l)
}

/// The status bar: one row at the bottom of its parent, wherever it is put.
unsafe extern "system" fn status_bar(h: Handle, message: u32, w: usize, l: isize) -> isize {
    const SB_SETTEXTA: u32 = 0x401;
    const SB_SIMPLE: u32 = 0x409;
    let Some(window) = object::<Window>(h) else { return 0 };
    match message {
        WM_CREATE | WM_SIZE => {
            let r = area(window.parent);
            window.rect = Rect::new(0, r.bottom - menu::BAR, r.right, r.bottom);
            0
        }
        SB_SETTEXTA => shows(h, WM_SETTEXT, 0, l),
        SB_SIMPLE => 1,
        _ => shows(h, message, w, l),
    }
}

// --- Dialogs and what is not there yet -----------------------------------------------------

macro_rules! gaps {
    ($($name:ident($($arg:ty),*) -> $value:expr;)*) => {
        $(#[unsafe(no_mangle)]
        pub extern "system" fn $name($(_: $arg),*) -> isize {
            missing(concat!("user32.dll!", stringify!($name)));
            $value
        })*
    };
}

gaps! {
    CheckDlgButton(Handle, i32, u32) -> 0;
    CloseClipboard() -> 0;
    DefDlgProcA(Handle, u32, usize, isize) -> 0;
    EmptyClipboard() -> 0;
    GetDlgItemTextA(Handle, i32, *mut u8, i32) -> 0;
    IsDialogMessageA(Handle, *mut u8) -> 0;
    IsDlgButtonChecked(Handle, i32) -> 0;
    OpenClipboard(Handle) -> 0;
    SendDlgItemMessageA(Handle, i32, u32, usize, isize) -> 0;
    SetClipboardData(u32, Handle) -> 0;
    WinHelpA(Handle, *const u8, u32, usize) -> 0;
}

/// Said on the console until it is a window.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn MessageBoxA(
    _: Handle,
    text: *const u8,
    _title: *const u8,
    _kind: u32,
) -> i32 {
    // SAFETY: the caller's string.
    let text = unsafe { bytes(text) };
    missing(core::str::from_utf8(&text[..text.len().min(120)]).unwrap_or("a message box"));
    1 // IDOK
}

// --- comdlg32 and comctl32 ---------------------------------------------------------------

/// The file dialogs, as if cancelled.
#[unsafe(no_mangle)]
pub extern "system" fn GetOpenFileNameA(_: *mut u8) -> Bool {
    FALSE
}

#[unsafe(no_mangle)]
pub extern "system" fn GetSaveFileNameA(_: *mut u8) -> Bool {
    FALSE
}

/// There is no printer.
#[unsafe(no_mangle)]
pub extern "system" fn PrintDlgA(_: *mut u8) -> Bool {
    FALSE
}

/// (comctl32's ordinal 17.) The status bar is always there.
#[unsafe(no_mangle)]
pub extern "system" fn InitCommonControls() {}
