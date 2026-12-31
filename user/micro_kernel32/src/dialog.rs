//! Dialogs, message boxes, and Windows' own controls. A control's text
//! stands at whole characters of the monitor's font, the nearest to where
//! the program put it: glyphs cost no RAM, and a font of 16 rows keeps lines
//! that far apart.

use crate::gdi32::{Dc, GetSysColor, Rect, screen};
use crate::menu::{letters, marked};
use crate::object::Text;
use crate::string::bytes;
use crate::user32::*;
use crate::*;
use core::ptr::null;

const WM_ENABLE: u32 = 0xa;
const WM_GETDLGCODE: u32 = 0x87;
const WM_LBUTTONDOWN: u32 = 0x201;
const WM_LBUTTONUP: u32 = 0x202;
const WM_LBUTTONDBLCLK: u32 = 0x203;
const WM_NCHITTEST: u32 = 0x84;
const BM_GETCHECK: u32 = 0xf0;
const BM_SETCHECK: u32 = 0xf1;
const BM_SETSTYLE: u32 = 0xf4;
const BM_CLICK: u32 = 0xf5;
const EM_GETSEL: u32 = 0xb0;
const EM_SETSEL: u32 = 0xb1;
const EM_REPLACESEL: u32 = 0xc2;
const EM_LIMITTEXT: u32 = 0xc5;
const DM_GETDEFID: u32 = 0x400;
const DM_SETDEFID: u32 = 0x401;
const EN_SETFOCUS: usize = 0x100;
const EN_KILLFOCUS: usize = 0x200;
const EN_CHANGE: usize = 0x300;
const WS_TABSTOP: u32 = 0x1_0000;
const WS_GROUP: u32 = 0x2_0000;
// WM_GETDLGCODE's answers.
const WANT_ARROWS: isize = 1;
const WANT_TAB: isize = 2;
const WANT_ALL: isize = 4;
const HAS_SELECTION: isize = 8;
const DEFAULT: isize = 0x10;
const PUSH: isize = 0x20;
const RADIO: isize = 0x40;
const WANT_CHARS: isize = 0x80;
const STATIC: isize = 0x100;
const A_BUTTON: isize = 0x2000;

const ERROR_CONTROL_ID_NOT_FOUND: u32 = 1421;
const IDOK: usize = 1;
const IDCANCEL: usize = 2;
const LETTER: i32 = 8;
const ROW: i32 = 16;

/// Where a control's text stands on the screen: the row of characters
/// nearest to its middle, or all of them of a text of several lines.
fn rows(h: Handle) -> Rect {
    let r = client(h);
    let near = |v: i32, to: i32| (v + to / 2).div_euclid(to) * to;
    let text = SendMessageA(h, WM_GETDLGCODE, 0, 0) & STATIC != 0;
    let count = if text { ((r.bottom - r.top + LETTER) / ROW).max(1) } else { 1 };
    let mut middle = (r.top + r.bottom) / 2;
    if text && count == 1 {
        // On the line of what it is the label of.
        let parent = object::<Window>(h).map_or(0, |w| w.parent);
        let beside = |&c: &Handle| {
            let r = client(c);
            r.top < middle
                && middle < r.bottom
                && SendMessageA(c, WM_GETDLGCODE, 0, 0) & (STATIC | A_BUTTON) == 0
        };
        if let Some(r) = children(parent).find(beside).map(client) {
            middle = (r.top + r.bottom) / 2;
        }
    }
    let top = near(middle - ROW * count / 2, ROW);
    let left = near(r.left, LETTER);
    Rect::new(left, top, near(r.right, LETTER).max(left + LETTER), top + ROW * count)
}

/// To draw a control with, in the dialog's client area.
fn paper(h: Handle) -> Dc {
    screen((0, 0), visible(top_of(h)))
}

/// `text`'s lines of at most `columns` characters, broken at blanks where
/// they can be. The number of lines.
fn wrap(text: &[u16], columns: usize, mut line: impl FnMut(usize, &[u16])) -> usize {
    let mut n = 0;
    for part in text.split(|&c| c == 10) {
        let mut rest = part.strip_suffix(&[13]).unwrap_or(part);
        loop {
            let mut end = rest.len();
            if end > columns {
                let blank = rest[..columns + 1].iter().rposition(|&c| c == 32);
                end = blank.filter(|&b| b > 0).unwrap_or(columns);
            }
            line(n, &rest[..end]);
            n += 1;
            rest = &rest[end..];
            rest = rest.strip_prefix(&[32]).unwrap_or(rest);
            if rest.is_empty() {
                break;
            }
        }
    }
    n
}

/// What a control says: without the marks of its letter.
fn plain(text: &[u16]) -> ([u16; 80], usize) {
    let (mut line, mut n) = ([32; 80], 0);
    line.iter_mut().zip(letters(text)).for_each(|(to, c)| (*to, n) = (c, n + 1));
    (line, n)
}

fn face() -> i32 {
    GetSysColor(15) as i32
}

/// A control's text's colour.
fn ink(w: &Window) -> u32 {
    GetSysColor(if w.style & WS_DISABLED != 0 { 17 } else { 8 })
}

/// Tells the parent of a control's event.
fn notify(h: Handle, event: usize) {
    if let Some(w) = object::<Window>(h) {
        let (parent, id) = (w.parent, w.id & 0xffff);
        SendMessageA(parent, WM_COMMAND, id | event << 16, h as isize);
    }
}

// --- Text -------------------------------------------------------------------------

fn draw_text(h: Handle, w: &Window) {
    const SS_NOPREFIX: u32 = 0x80;
    let (r, dc) = (rows(h), paper(h));
    dc.fill(r, face());
    let columns = ((r.right - r.left) / LETTER) as usize;
    wrap(w.text.get(), columns.max(1), |n, line| {
        let marks = w.style & SS_NOPREFIX == 0;
        let (shown, count) = if marks { plain(line) } else { ([0; 80], 0) };
        let line = if marks { &shown[..count] } else { line };
        // SS_CENTER, SS_RIGHT.
        let free = columns.saturating_sub(line.len()) as i32;
        let x = match w.style & 0xf {
            1 => free / 2,
            2 => free,
            _ => 0,
        };
        let y = r.top + ROW * n as i32;
        if y < r.bottom {
            dc.text((r.left + LETTER * x, y), line, ink(w), face());
        }
    });
}

/// A control that shows its text, and lets the pointer through.
pub fn shows(h: Handle, message: u32, w: usize, l: isize) -> isize {
    let Some(window) = object::<Window>(h) else { return 0 };
    match message {
        WM_NCHITTEST => -1,
        WM_GETDLGCODE => STATIC,
        WM_PAINT => {
            window.invalid = Rect::default();
            draw_text(h, window);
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

pub unsafe extern "system" fn static_text(h: Handle, message: u32, w: usize, l: isize) -> isize {
    shows(h, message, w, l)
}

// --- Buttons ----------------------------------------------------------------------

/// A button's kind, of its style.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Push {
    /// The one that Enter pushes?
    Button(bool),
    /// Whether it changes by itself.
    Check(bool),
    Radio(bool),
    Group,
}

fn push(style: u32) -> Push {
    match style & 15 {
        0 => Push::Button(false),
        1 => Push::Button(true),
        n @ (2 | 3) => Push::Check(n == 3),
        n @ (4 | 9) => Push::Radio(n == 9),
        7 => Push::Group,
        _ => {
            missing("user32.dll: a button of this style (as a simple one)");
            Push::Button(false)
        }
    }
}

/// `extra`'s: whether it is checked, and whether it is held down.
const CHECKED: usize = 0;
const HELD: usize = 1;

fn draw_button(h: Handle, w: &Window) {
    let (r, dc, kind) = (rows(h), paper(h), push(w.style));
    let (mut line, mut n) = plain(w.text.get());
    let has_focus = g().focus == h;
    let columns = ((r.right - r.left) / LETTER) as usize;
    match kind {
        Push::Group => {
            // A frame; the text in its first row.
            let r = client(h);
            let near = |v: i32, to: i32| (v + to / 2).div_euclid(to) * to;
            let (top, bottom) = (near(r.top, ROW), near(r.bottom, ROW) - ROW);
            let (left, right) = (near(r.left, LETTER), near(r.right, LETTER) - LETTER);
            let edge = |y: i32, ends: [u16; 2]| {
                let mut line = [0x2500; 80];
                let last = ((right - left) / LETTER).clamp(1, 79) as usize;
                (line[0], line[last]) = (ends[0], ends[1]);
                dc.text((left, y), &line[..last + 1], GetSysColor(16), face());
            };
            edge(top, [0x250c, 0x2510]);
            edge(bottom, [0x2514, 0x2518]);
            for y in (top + ROW..bottom).step_by(ROW as usize) {
                dc.text((left, y), &[0x2502], GetSysColor(16), face());
                dc.text((right, y), &[0x2502], GetSysColor(16), face());
            }
            if n > 0 {
                line.copy_within(..78, 1);
                line[0] = 32;
                dc.text((left + LETTER, top), &line[..n.min(77) + 2], ink(w), face());
            }
        }
        Push::Button(_) => {
            // One row high, raised: its edges are lines of pixels.
            n = n.min(columns.saturating_sub(2));
            dc.fill(r, face());
            let x = r.left + LETTER * ((columns - n) / 2) as i32;
            if has_focus {
                let r = Rect::new(r.left + 8, r.top, r.right - 8, r.bottom);
                dc.fill(r, GetSysColor(13) as i32);
                dc.text((x, r.top), &line[..n], GetSysColor(14), GetSysColor(13) as i32);
            } else {
                dc.text((x, r.top), &line[..n], ink(w), face());
            }
            let (light, dark) = (GetSysColor(20) as i32, GetSysColor(6) as i32);
            let (above, below) = if w.extra[HELD] != 0 { (dark, light) } else { (light, dark) };
            dc.fill(Rect::new(r.left, r.top, r.right, r.top + 1), above);
            dc.fill(Rect::new(r.left, r.top, r.left + 1, r.bottom), above);
            dc.fill(Rect::new(r.left, r.bottom - 1, r.right, r.bottom), below);
            dc.fill(Rect::new(r.right - 1, r.top, r.right, r.bottom), below);
        }
        Push::Check(_) | Push::Radio(_) => {
            dc.fill(r, face());
            let on = w.extra[CHECKED] != 0;
            let mut mark = if kind == push(w.style & !15 | 2) || matches!(kind, Push::Check(_)) {
                [0x5b, 0xd7, 0x5d]
            } else {
                [0x28, 0x2022, 0x29]
            };
            if !on {
                mark[1] = 32;
            }
            dc.text((r.left, r.top), &mark, ink(w), face());
            let (ink, back) = if has_focus {
                (GetSysColor(14), GetSysColor(13) as i32)
            } else {
                (ink(w), face())
            };
            n = n.min(columns.saturating_sub(4));
            dc.text((r.left + 4 * LETTER, r.top), &line[..n], ink, back);
        }
    }
}

/// What a click does: a check changes, one radio button of its group is on.
fn click(h: Handle) {
    let Some(w) = object::<Window>(h) else { return };
    match push(w.style) {
        Push::Check(true) => {
            SendMessageA(h, BM_SETCHECK, usize::from(w.extra[CHECKED] == 0), 0);
        }
        Push::Radio(true) => {
            for other in group(h) {
                let radio = |w: &&mut Window| matches!(push(w.style), Push::Radio(_));
                if SendMessageA(other, WM_GETDLGCODE, 0, 0) & RADIO != 0
                    && object::<Window>(other).filter(radio).is_some()
                {
                    SendMessageA(other, BM_SETCHECK, usize::from(other == h), 0);
                }
            }
        }
        _ => {}
    }
    notify(h, 0); // BN_CLICKED
}

pub unsafe extern "system" fn button(h: Handle, message: u32, w: usize, l: isize) -> isize {
    let Some(window) = object::<Window>(h) else { return 0 };
    let again = || invalidate(h, area(h), false);
    let kind = push(window.style);
    match message {
        WM_NCHITTEST if kind == Push::Group => return -1,
        WM_GETDLGCODE => {
            return match kind {
                Push::Button(true) => A_BUTTON | DEFAULT,
                Push::Button(false) => A_BUTTON | PUSH,
                Push::Check(_) => A_BUTTON,
                Push::Radio(_) => A_BUTTON | RADIO,
                Push::Group => STATIC,
            };
        }
        WM_PAINT => {
            window.invalid = Rect::default();
            draw_button(h, window);
        }
        WM_SETTEXT => {
            // SAFETY: the sender's string.
            window.text = Text::new(unsafe { bytes(l as *const u8) });
            again();
            return 1;
        }
        BM_GETCHECK => return window.extra[CHECKED] as isize,
        BM_SETCHECK => {
            if matches!(kind, Push::Radio(_)) {
                // Tab stops at the one that is on.
                let stop = if w != 0 { WS_TABSTOP } else { 0 };
                window.style = window.style & !WS_TABSTOP | stop;
            }
            if core::mem::replace(&mut window.extra[CHECKED], w) != w {
                again();
            }
        }
        BM_SETSTYLE => {
            window.style = window.style & !0xffff | w as u32 & 0xffff;
            again();
        }
        BM_CLICK => click(h),
        WM_SETFOCUS | WM_KILLFOCUS | WM_ENABLE => {
            window.extra[HELD] = 0;
            again();
        }
        WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
            SetFocus(h);
            SetCapture(h);
            window.extra[HELD] = 1;
            again();
        }
        WM_LBUTTONUP if window.extra[HELD] != 0 => {
            window.extra[HELD] = 0;
            ReleaseCapture();
            again();
            if area(h).has((l as i16 as i32, (l >> 16) as i16 as i32)) {
                click(h);
            }
        }
        WM_KEYDOWN if w == 0x20 => {
            window.extra[HELD] = 1;
            again();
        }
        WM_KEYUP if w == 0x20 && window.extra[HELD] != 0 => {
            window.extra[HELD] = 0;
            again();
            click(h);
        }
        WM_CHAR | WM_ERASEBKGND => {}
        _ => return DefWindowProcA(h, message, w, l),
    }
    0
}

// --- One line to type in ------------------------------------------------------------

// `extra`'s: where the next character goes and the selection's other end,
// the most characters (0: any number), and the first one that is shown.
const CARET: usize = 0;
const ANCHOR: usize = 1;
const LIMIT: usize = 2;
const FIRST: usize = 3;

const ES_READONLY: u32 = 0x800;

fn draw_edit(h: Handle, w: &mut Window) {
    let (r, dc) = (rows(h), paper(h));
    let columns = ((r.right - r.left) / LETTER).min(80) as usize;
    let caret = w.extra[CARET];
    if caret < w.extra[FIRST] {
        w.extra[FIRST] = caret;
    } else if caret >= w.extra[FIRST] + columns {
        w.extra[FIRST] = caret + 1 - columns;
    }
    let first = w.extra[FIRST];
    let still = w.style & (WS_DISABLED | ES_READONLY) != 0;
    let back = if still { face() } else { GetSysColor(5) as i32 };
    let mut line = [32; 80];
    let text = w.text.get().get(first..).unwrap_or(&[]);
    line[..columns].iter_mut().zip(text).for_each(|(to, &c)| *to = c);
    dc.text((r.left, r.top), &line[..columns], ink(w), back);
    if g().focus != h {
        return;
    }
    // What is selected, or the caret: the character it stands before.
    let (a, b) = selected(w);
    let b = if a == b { b + 1 } else { b };
    let (a, b) = (a.max(first) - first, (b.max(first) - first).min(columns));
    if a < b {
        let at = (r.left + LETTER * a as i32, r.top);
        dc.text(at, &line[a..b], GetSysColor(14), GetSysColor(13) as i32);
    }
}

/// The selection in order.
fn selected(w: &Window) -> (usize, usize) {
    let (a, b) = (w.extra[CARET], w.extra[ANCHOR]);
    (a.min(b), a.max(b))
}

/// `with` in the selection's place; the program hears of it.
fn replace(h: Handle, with: impl Iterator<Item = u16> + Clone) {
    let Some(w) = object::<Window>(h) else { return };
    let (a, b) = selected(w);
    let text = w.text.get();
    let (a, b) = (a.min(text.len()), b.min(text.len()));
    let limit = if w.extra[LIMIT] == 0 { 0x7ffe } else { w.extra[LIMIT] };
    let room = limit.saturating_sub(text.len() - (b - a));
    let count = with.clone().take(room).count();
    let before = text[..a].iter().copied();
    let new = Text::of(before.chain(with.take(room)).chain(text[b..].iter().copied()));
    w.text = new;
    (w.extra[CARET], w.extra[ANCHOR]) = (a + count, a + count);
    invalidate(h, area(h), false);
    notify(h, EN_CHANGE);
}

pub unsafe extern "system" fn edit(h: Handle, message: u32, w: usize, l: isize) -> isize {
    let Some(window) = object::<Window>(h) else { return 0 };
    let again = || invalidate(h, area(h), false);
    let count = window.text.get().len();
    let writes = window.style & ES_READONLY == 0;
    let g = g();
    match message {
        WM_CREATE if window.style & 4 != 0 => {
            missing("user32.dll: an edit control of several lines")
        }
        WM_GETDLGCODE => return WANT_ARROWS | WANT_CHARS | HAS_SELECTION,
        WM_PAINT => {
            window.invalid = Rect::default();
            draw_edit(h, window);
        }
        WM_SETTEXT => {
            // SAFETY: the sender's string.
            window.text = Text::new(unsafe { bytes(l as *const u8) });
            window.extra[CARET] = 0;
            window.extra[ANCHOR] = 0;
            again();
            notify(h, EN_CHANGE);
            return 1;
        }
        EM_LIMITTEXT => window.extra[LIMIT] = w,
        EM_GETSEL => {
            let (a, b) = selected(window);
            for (out, v) in [(w, a), (l as usize, b)] {
                if out != 0 {
                    // SAFETY: the sender's DWORDs.
                    unsafe { (out as *mut u32).write_unaligned(v as u32) };
                }
            }
            return (a | b << 16) as isize;
        }
        EM_SETSEL => {
            let end = |v: i32| if v < 0 { count } else { (v as usize).min(count) };
            // (-1: nothing is selected any more.)
            let caret = end(l as i32);
            window.extra[ANCHOR] = if w as i32 == -1 { caret } else { end(w as i32) };
            window.extra[CARET] = caret;
            again();
        }
        // SAFETY: the sender's string.
        EM_REPLACESEL => replace(h, ansi::units(unsafe { bytes(l as *const u8) })),
        WM_SETFOCUS | WM_KILLFOCUS => {
            again();
            notify(h, if message == WM_SETFOCUS { EN_SETFOCUS } else { EN_KILLFOCUS });
        }
        WM_LBUTTONDOWN => {
            let r = client(h);
            let x = r.left + l as i16 as i32 - rows(h).left;
            let at = window.extra[FIRST] + (x.max(0) / LETTER) as usize;
            (window.extra[CARET], window.extra[ANCHOR]) = (at.min(count), at.min(count));
            SetFocus(h);
            again();
        }
        WM_KEYDOWN => {
            let caret = window.extra[CARET];
            let to = match w {
                0x25 => caret.saturating_sub(1),
                0x27 => (caret + 1).min(count),
                0x24 => 0,
                0x23 => count,
                0x2e if writes => {
                    if window.extra[ANCHOR] == caret {
                        window.extra[ANCHOR] = (caret + 1).min(count);
                    }
                    replace(h, core::iter::empty());
                    return 0;
                }
                _ => return 0,
            };
            window.extra[CARET] = to;
            if !g.with[0] {
                window.extra[ANCHOR] = to;
            }
            again();
        }
        WM_CHAR => match w {
            1 => _ = SendMessageA(h, EM_SETSEL, 0, -1),
            8 if writes => {
                if window.extra[ANCHOR] == window.extra[CARET] {
                    window.extra[ANCHOR] = window.extra[CARET].saturating_sub(1);
                }
                replace(h, core::iter::empty());
            }
            // ES_NUMBER.
            _ if window.style & 0x2000 != 0 && !(0x30..=0x39).contains(&w) => {}
            32.. if writes => replace(h, core::iter::once(w as u16)),
            _ => {}
        },
        WM_ERASEBKGND => {}
        _ => return DefWindowProcA(h, message, w, l),
    }
    0
}

// --- A list to choose one of ----------------------------------------------------------

// `extra`'s: a menu of the strings, and which is chosen, from 1 on.
const LIST: usize = 0;
const CHOSEN: usize = 1;

/// A person's choice, which the program hears of.
fn choose(h: Handle, n: usize) {
    const CBN_SELCHANGE: usize = 1;
    let Some(w) = object::<Window>(h) else { return };
    let count = menu::GetMenuItemCount(w.extra[LIST]).max(0) as usize;
    if n != w.extra[CHOSEN] && (1..=count).contains(&n) {
        w.extra[CHOSEN] = n;
        invalidate(h, area(h), false);
        notify(h, CBN_SELCHANGE);
    }
}

pub unsafe extern "system" fn combo_box(h: Handle, message: u32, w: usize, l: isize) -> isize {
    const CB_ADDSTRING: u32 = 0x143;
    const CB_GETCOUNT: u32 = 0x146;
    const CB_GETCURSEL: u32 = 0x147;
    const CB_RESETCONTENT: u32 = 0x14b;
    const CB_SETCURSEL: u32 = 0x14e;
    let Some(window) = object::<Window>(h) else { return 0 };
    let again = || invalidate(h, area(h), false);
    let count = menu::GetMenuItemCount(window.extra[LIST]).max(0) as usize;
    let chosen = window.extra[CHOSEN];
    match message {
        WM_CREATE => {
            if window.style & 3 != 3 {
                missing("user32.dll: a combo box to type in (only its list)");
            }
            // The height was its open list's, too.
            window.rect.bottom = window.rect.top + ROW + 8;
            window.extra[LIST] = menu::CreateMenu();
        }
        WM_DESTROY => _ = menu::DestroyMenu(window.extra[LIST]),
        // SAFETY: the sender's string.
        CB_ADDSTRING => unsafe {
            menu::AppendMenuA(window.extra[LIST], 0, count + 1, l as *const u8);
            return count as isize;
        },
        CB_GETCOUNT => return count as isize,
        CB_RESETCONTENT => {
            menu::DestroyMenu(window.extra[LIST]);
            window.extra[LIST] = menu::CreateMenu();
            window.extra[CHOSEN] = 0;
            again();
        }
        CB_GETCURSEL => return chosen as isize - 1,
        CB_SETCURSEL => {
            window.extra[CHOSEN] = if w < count { w + 1 } else { 0 };
            again();
            return if w < count { w as isize } else { -1 };
        }
        0x140..=0x15f => missing("user32.dll: this message to a combo box"),
        WM_GETDLGCODE => return WANT_ARROWS,
        WM_PAINT => {
            window.invalid = Rect::default();
            let (r, dc) = (rows(h), paper(h));
            let columns = ((r.right - r.left) / LETTER).clamp(4, 80) as usize;
            let text = menu::text(window.extra[LIST], chosen.wrapping_sub(1));
            let (mut line, _) = plain(text);
            line[columns - 3..].fill(32);
            let back = GetSysColor(5) as i32;
            let (ink, back) = if g().focus == h {
                (GetSysColor(14), GetSysColor(13) as i32)
            } else {
                (ink(window), back)
            };
            dc.text((r.left, r.top), &line[..columns - 3], ink, back);
            let at = r.left + LETTER * (columns as i32 - 3);
            dc.text((at, r.top), &[32, 0x25bc, 32], 0, face());
        }
        WM_SETFOCUS | WM_KILLFOCUS | WM_ENABLE => again(),
        WM_KEYDOWN => match w {
            0x26 | 0x25 => choose(h, chosen.saturating_sub(1)),
            0x28 | 0x27 => choose(h, chosen + 1),
            0x24 => choose(h, 1),
            0x23 => choose(h, count),
            0x73 | 0x20 => _ = SendMessageA(h, WM_LBUTTONDOWN, 0, 0),
            _ => {}
        },
        WM_LBUTTONDOWN if count > 0 => {
            SetFocus(h);
            update();
            let n = menu::pick(window.extra[LIST], rows(h), chosen.max(1) - 1);
            choose(h, n.map_or(0, |n| n + 1));
        }
        WM_CHAR | WM_ERASEBKGND => {}
        _ => return DefWindowProcA(h, message, w, l),
    }
    0
}

// --- Dialogs --------------------------------------------------------------------------

/// The controls of `h`'s group: from one with WS_GROUP to the next.
fn group(h: Handle) -> impl Iterator<Item = Handle> {
    let parent = object::<Window>(h).map_or(0, |w| w.parent);
    let starts = |&c: &Handle| object::<Window>(c).is_some_and(|w| w.style & WS_GROUP != 0);
    let mut first = 0;
    for c in children(parent) {
        if first == 0 || starts(&c) {
            first = c;
        }
        if c == h {
            break;
        }
    }
    let mut on = false;
    children(parent)
        .skip_while(move |&c| c != first)
        .take_while(move |c| !(core::mem::replace(&mut on, true) && starts(c)))
}

fn reachable(h: Handle) -> bool {
    let on = |w: &mut Window| w.style & (WS_VISIBLE | WS_DISABLED) == WS_VISIBLE;
    object::<Window>(h).is_some_and(on)
}

/// The one after `from` in a row of controls, or before it, around the end.
fn beside(from: Handle, back: bool, all: impl Iterator<Item = Handle>) -> Option<Handle> {
    let (mut first, mut before, mut last, mut found) = (None, None, None, false);
    for c in all {
        if c == from {
            (found, before) = (true, last);
        } else if found && !back {
            return Some(c);
        }
        first = first.or(Some(c));
        last = Some(c);
    }
    if back { before.or(last) } else { first }
}

/// The controls that Tab stops at.
fn stops(h: Handle) -> impl Iterator<Item = Handle> {
    let stop = |w: &mut Window| w.style & WS_TABSTOP != 0;
    children(h).filter(move |&c| reachable(c) && object::<Window>(c).is_some_and(stop))
}

/// The focus as the keyboard moves it.
fn focus(h: Handle) {
    SetFocus(h);
    if SendMessageA(h, WM_GETDLGCODE, 0, 0) & HAS_SELECTION != 0 {
        SendMessageA(h, EM_SETSEL, 0, -1);
    }
}

pub fn item(h: Handle, id: usize) -> Handle {
    children(h).find(|&c| object::<Window>(c).is_some_and(|w| w.id == id)).unwrap_or(0)
}

/// The number of the button that Enter pushes.
fn default_id(h: Handle) -> Option<usize> {
    let of = |c: Handle| SendMessageA(c, WM_GETDLGCODE, 0, 0) & DEFAULT != 0;
    children(h).find(|&c| of(c)).and_then(|c| object::<Window>(c)).map(|w| w.id)
}

/// The window procedure of dialogs: the program's dialog procedure first
/// (DWLP_DLGPROC, and DWLP_MSGRESULT for its answer).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DefDlgProcA(h: Handle, message: u32, w: usize, l: isize) -> isize {
    let Some(window) = object::<Window>(h) else { return 0 };
    if window.extra[1] != 0 {
        window.extra[0] = 0;
        // SAFETY: the program's DLGPROC.
        let done = unsafe {
            let proc: extern "system" fn(Handle, u32, usize, isize) -> isize =
                core::mem::transmute(window.extra[1]);
            proc(h, message, w, l)
        };
        if done != 0 {
            // Some messages' answer is the procedure's own.
            return match message {
                0x2e | 0x2f | 0x37 | 0x39 | 0x110 | 0x132..=0x138 => done,
                _ => object::<Window>(h).map_or(0, |w| w.extra[0] as isize),
            };
        }
    }
    match message {
        WM_ERASEBKGND => {
            object::<Dc>(w).map(|dc| dc.fill(area(h), face()));
            1
        }
        WM_SETFOCUS => {
            if let Some(first) = stops(h).next() {
                focus(first);
            }
            0
        }
        WM_CLOSE => {
            let cancel = item(h, IDCANCEL);
            if cancel == 0 || reachable(cancel) {
                post(h, WM_COMMAND, IDCANCEL, cancel as isize, 0);
            }
            0
        }
        DM_GETDEFID => default_id(h).map_or(0, |id| (id | 0x534b << 16) as isize),
        DM_SETDEFID => {
            for c in children(h) {
                let code = SendMessageA(c, WM_GETDLGCODE, 0, 0);
                let is = object::<Window>(c).is_some_and(|c| c.id == w);
                if code & (DEFAULT | PUSH) != 0 && is != (code & DEFAULT != 0) {
                    SendMessageA(c, BM_SETSTYLE, is.into(), 1);
                }
            }
            1
        }
        _ => DefWindowProcA(h, message, w, l),
    }
}

/// The keyboard in a dialog: Tab, the arrows, Enter, Escape and marked
/// letters. What is none of these goes to its window.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn IsDialogMessageA(h: Handle, m: *const Msg) -> Bool {
    // SAFETY: the caller's MSG.
    let (to, message, w) = unsafe { ((*m).window, (*m).message, (*m).w) };
    if object::<Window>(h).is_none()
        || to != h && object::<Window>(to).is_none_or(|w| w.parent != h)
    {
        return FALSE;
    }
    let code = SendMessageA(to, WM_GETDLGCODE, 0, 0);
    let shift = g().with[0];
    match (message, w) {
        (WM_KEYDOWN, 9) if code & (WANT_TAB | WANT_ALL) == 0 => {
            if let Some(next) = beside(to, shift, stops(h)) {
                focus(next);
            }
        }
        (WM_KEYDOWN, 0x25..=0x28) if code & (WANT_ARROWS | WANT_ALL) == 0 => {
            let back = w < 0x27;
            if let Some(next) = beside(to, back, group(to).filter(|&c| reachable(c))) {
                focus(next);
                if SendMessageA(next, WM_GETDLGCODE, 0, 0) & RADIO != 0 {
                    SendMessageA(next, BM_CLICK, 0, 0);
                }
            }
        }
        (WM_KEYDOWN, 13) if code & WANT_ALL == 0 => {
            let own = object::<Window>(to).filter(|_| code & (PUSH | DEFAULT) != 0).map(|w| w.id);
            let id = own.or_else(|| default_id(h)).unwrap_or(IDOK);
            let button = item(h, id);
            if button == 0 || reachable(button) {
                SendMessageA(h, WM_COMMAND, id, button as isize);
            }
        }
        (WM_KEYDOWN, 27) if code & WANT_ALL == 0 => {
            SendMessageA(h, WM_COMMAND, IDCANCEL, item(h, IDCANCEL) as isize);
        }
        (WM_SYSCHAR, _) => letter(h, w as u16),
        (WM_CHAR, _) if code & (WANT_CHARS | WANT_ALL) == 0 && w > 32 => letter(h, w as u16),
        _ => {
            // SAFETY: the caller's MSG.
            unsafe {
                TranslateMessage(m);
                DispatchMessageA(m);
            }
        }
    }
    TRUE
}

/// The control whose text marks that letter: a button is pushed, and what
/// only has a text leads to the control behind it.
fn letter(h: Handle, c: u16) {
    let c = if (0x41..=0x5a).contains(&c) { c + 32 } else { c };
    let has = |&h: &Handle| object::<Window>(h).is_some_and(|w| marked(w.text.get()) == Some(c));
    let Some(found) = children(h).filter(|&c| reachable(c)).find(has) else { return };
    if SendMessageA(found, WM_GETDLGCODE, 0, 0) & A_BUTTON != 0 {
        focus(found);
        SendMessageA(found, BM_CLICK, 0, 0);
    } else if let Some(next) =
        children(h).skip_while(|&c| c != found).skip(1).find(|&c| stops(h).any(|s| s == c))
    {
        focus(next);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetDlgItem(h: Handle, id: i32) -> Handle {
    match item(h, id as usize) {
        0 => fail(ERROR_CONTROL_ID_NOT_FOUND) as Handle,
        item => item,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn SendDlgItemMessageA(
    h: Handle,
    id: i32,
    message: u32,
    w: usize,
    l: isize,
) -> isize {
    match GetDlgItem(h, id) {
        0 => 0,
        item => SendMessageA(item, message, w, l),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn CheckDlgButton(h: Handle, id: i32, check: u32) -> Bool {
    SendDlgItemMessageA(h, id, BM_SETCHECK, check as usize, 0);
    (item(h, id as usize) != 0).into()
}

#[unsafe(no_mangle)]
pub extern "system" fn IsDlgButtonChecked(h: Handle, id: i32) -> u32 {
    SendDlgItemMessageA(h, id, BM_GETCHECK, 0, 0) as u32
}

#[unsafe(no_mangle)]
pub extern "system" fn GetDlgItemTextA(h: Handle, id: i32, out: *mut u8, room: i32) -> u32 {
    SendDlgItemMessageA(h, id, WM_GETTEXT, room.max(0) as usize, out as isize) as u32
}

// --- Message boxes -----------------------------------------------------------------------

/// A message box's dialog procedure: the button is the answer. Escape and
/// the X are Cancel, or the OK that is alone, or nothing.
extern "system" fn answered(h: Handle, message: u32, w: usize, _: isize) -> isize {
    if message == WM_COMMAND && w >> 16 == 0 {
        let alone = || item(h, IDOK) != 0;
        g().answer = match w {
            IDCANCEL if item(h, IDCANCEL) == 0 => i32::from(alone()),
            w => w as i32,
        };
    }
    (message == WM_COMMAND).into()
}

/// The text over a row of buttons, until one is pushed. (The icons of
/// Windows are left out.)
#[unsafe(no_mangle)]
pub unsafe extern "system" fn MessageBoxA(
    owner: Handle,
    text: *const u8,
    title: *const u8,
    kind: u32,
) -> i32 {
    const WIDEST: usize = 60;
    const BUTTON: i32 = 10;
    let of: &[(usize, &[u8])] = match kind & 15 {
        1 => &[(1, b"OK\0"), (2, b"Cancel\0")],
        2 => &[(3, b"&Abort\0"), (4, b"&Retry\0"), (5, b"&Ignore\0")],
        3 => &[(6, b"&Yes\0"), (7, b"&No\0"), (2, b"Cancel\0")],
        4 => &[(6, b"&Yes\0"), (7, b"&No\0")],
        5 => &[(4, b"&Retry\0"), (2, b"Cancel\0")],
        6 => &[(2, b"Cancel\0"), (10, b"&Try Again\0"), (11, b"&Continue\0")],
        _ => &[(1, b"OK\0")],
    };
    let title = if title.is_null() { c"Error".as_ptr().cast() } else { title };
    // SAFETY: the caller's string.
    let shown = Text::new(unsafe { bytes(text) });
    let mut widest = of.len() * (BUTTON as usize + 2);
    let lines = wrap(shown.get(), WIDEST, |_, line| widest = widest.max(line.len())) as i32;
    let lines = lines.min(SCREEN.bottom / ROW - 6);
    let (width, height) = (LETTER * (widest as i32 + 4), ROW * (lines + 4));
    let style = WS_POPUP | WS_CAPTION;
    // SAFETY: strings that end, and a window of this file's class.
    unsafe {
        let make = |class: *const u8, text, style, r: [i32; 4], parent, id| {
            CreateWindowExA(0, class, text, style, r[0], r[1], r[2], r[3], parent, id, 0, null())
        };
        let size = [0, 0, width + 16, height + 32];
        let h = make(c"#32770".as_ptr().cast(), title, style, size, owner, 0);
        if h == 0 {
            return 0;
        }
        let r = [2 * LETTER, ROW, LETTER * widest as i32, ROW * lines];
        let child = WS_CHILD | WS_VISIBLE;
        make(c"STATIC".as_ptr().cast(), text, child | 0x80, r, h, 0xffff);
        let count = of.len() as i32;
        let mut x = (width - LETTER * (count * (BUTTON + 2) - 2)) / 2 / LETTER * LETTER;
        let (default, mut first) = ((kind >> 8 & 3) as usize, 0);
        for (n, &(id, name)) in of.iter().enumerate() {
            let style = child | WS_TABSTOP | u32::from(n == default);
            let r = [x, ROW * (lines + 2), LETTER * BUTTON, ROW];
            let button = make(c"BUTTON".as_ptr().cast(), name.as_ptr(), style, r, h, id);
            if n == default {
                first = button;
            }
            x += LETTER * (BUTTON + 2);
        }
        if let Some(w) = object::<Window>(h) {
            w.extra[1] = answered as *const () as usize;
        }
        run(h, owner, first)
    }
}

/// Shows a dialog of this file's and waits for its answer; the owner is
/// disabled meanwhile.
///
/// SAFETY: `h` is `MessageBoxA`'s.
unsafe fn run(h: Handle, owner: Handle, first: Handle) -> i32 {
    let was = owner != 0 && EnableWindow(owner, FALSE) == 0;
    ShowWindow(h, 1);
    focus(first);
    g().answer = 0;
    let mut m = Msg::default();
    while g().answer == 0 && object::<Window>(h).is_some() {
        // SAFETY: our MSG.
        unsafe {
            if GetMessageA(&mut m, 0, 0, 0) == 0 {
                PostQuitMessage(m.w as i32); // the program's own loop's
                break;
            }
            if IsDialogMessageA(h, &m) == 0 {
                TranslateMessage(&m);
                DispatchMessageA(&m);
            }
        }
    }
    if was {
        EnableWindow(owner, TRUE);
    }
    DestroyWindow(h);
    g().answer
}
