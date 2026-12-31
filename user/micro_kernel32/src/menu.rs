//! Menus: their items, the bar, below the title bar, and the pop-up menus
//! while a person chooses. The texts stand at whole characters of the
//! monitor's font, and the frames are its line characters, so that menus
//! cost no RAM for pixels.

use crate::gdi32::{GetSysColor, Rect, screen};
use crate::input::Event;
use crate::object::Text;
use crate::string::bytes;
use crate::user32::*;
use crate::*;

/// The bar's height, a row of the monitor's font.
pub const BAR: i32 = 16;

/// Where the bar is.
fn top(style: u32) -> i32 {
    if style & WS_CAPTION == WS_CAPTION { title::HEIGHT } else { 0 }
}

const WM_INITMENUPOPUP: u32 = 0x117;
const LETTER: i32 = 8;
const MOST: usize = 32;

const MF_GRAYED: u32 = 3; // MF_GRAYED | MF_DISABLED
const MF_CHECKED: u32 = 8;
const MF_POPUP: u32 = 0x10;
const MF_SEPARATOR: u32 = 0x800;
const MF_BYPOSITION: u32 = 0x400;

pub struct Item {
    pub flags: u32,
    /// The command, or the pop-up menu's handle.
    pub id: usize,
    pub text: Text,
}

pub struct Menu {
    items: *mut Item,
    count: usize,
}

impl Menu {
    pub fn items(&self) -> &'static mut [Item] {
        if self.count == 0 {
            return &mut [];
        }
        // SAFETY: `AppendMenuA` made them; one thread.
        unsafe { core::slice::from_raw_parts_mut(self.items, self.count) }
    }
}

impl Drop for Menu {
    fn drop(&mut self) {
        for item in self.items() {
            if item.flags & MF_POPUP != 0 {
                delete::<Menu>(item.id);
            }
            item.text = Text::NONE;
        }
        // SAFETY: the menu's block, or null.
        unsafe { heap::HeapFree(1, 0, self.items.cast()) };
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateMenu() -> Handle {
    insert(Menu { items: core::ptr::null_mut(), count: 0 })
}

#[unsafe(no_mangle)]
pub extern "system" fn DestroyMenu(h: Handle) -> Bool {
    delete::<Menu>(h).into()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AppendMenuA(
    h: Handle,
    flags: u32,
    id: usize,
    text: *const u8,
) -> Bool {
    let Some(menu) = object::<Menu>(h) else { return fail(1401) }; // ERROR_INVALID_MENU_HANDLE
    if menu.count == MOST {
        missing("user32.dll!AppendMenuA: more than 32 items");
        return fail(ERROR_NOT_SUPPORTED);
    }
    // MF_BITMAP and MF_OWNERDRAW have no string.
    let string = flags & 0x904 == 0;
    // SAFETY: the caller's string; the menu's block, made larger by eights.
    unsafe {
        if menu.count.is_multiple_of(8) {
            let size = (menu.count + 8) * size_of::<Item>();
            let items = ucrt::realloc(menu.items.cast(), size);
            if items.is_null() {
                return FALSE;
            }
            menu.items = items.cast();
        }
        let text = if string { Text::new(bytes(text)) } else { Text::NONE };
        menu.items.add(menu.count).write(Item { flags, id, text });
    }
    menu.count += 1;
    TRUE
}

/// The text of the `n`th item.
pub fn text(h: Handle, n: usize) -> &'static [u16] {
    object::<Menu>(h).and_then(|m| m.items().get(n)).map_or(&[], |item| item.text.get())
}

/// The item that `id` means, in the pop-up menus too.
fn find(h: Handle, id: usize, flags: u32) -> Option<&'static mut Item> {
    let items = object::<Menu>(h)?.items();
    if flags & MF_BYPOSITION != 0 {
        return items.get_mut(id);
    }
    items.iter_mut().find_map(|item| match item.flags & MF_POPUP {
        0 => (item.id == id).then_some(item),
        _ => find(item.id, id, flags),
    })
}

/// Sets some flags of an item: those it had, or -1.
fn change(h: Handle, id: u32, flags: u32, which: u32) -> u32 {
    let Some(item) = find(h, id as usize, flags) else { return u32::MAX };
    let old = item.flags & which;
    item.flags = item.flags & !which | flags & which;
    old
}

#[unsafe(no_mangle)]
pub extern "system" fn CheckMenuItem(h: Handle, id: u32, flags: u32) -> u32 {
    change(h, id, flags, MF_CHECKED)
}

#[unsafe(no_mangle)]
pub extern "system" fn EnableMenuItem(h: Handle, id: u32, flags: u32) -> u32 {
    change(h, id, flags, MF_GRAYED)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetMenuItemCount(h: Handle) -> i32 {
    object::<Menu>(h).map_or(-1, |m| m.count as i32)
}

/// How many characters an item's text shows: `&` marks a letter and is not
/// one.
pub fn letters(text: &[u16]) -> impl Iterator<Item = u16> + '_ {
    let mut marked = false;
    text.iter().copied().filter(move |&c| {
        marked = c == u16::from(b'&') && !marked;
        !marked
    })
}

fn low(c: u16) -> u16 {
    if (0x41..=0x5a).contains(&c) { c + 32 } else { c }
}

/// The letter behind a text's `&`, a small one.
pub fn marked(text: &[u16]) -> Option<u16> {
    let and = u16::from(b'&');
    let mut rest = text.iter();
    while let Some(&c) = rest.next() {
        if c == and {
            match rest.next() {
                Some(&c) if c != and => return Some(low(c)),
                _ => {}
            }
        }
    }
    None
}

/// Where the bar's `n`th item stands: a space before its text and one
/// behind.
fn place(menu: &Menu, n: usize) -> Option<(i32, i32)> {
    let mut x = 0;
    for (i, item) in menu.items().iter().enumerate() {
        let width = LETTER * (letters(item.text.get()).count() as i32 + 2);
        if i == n {
            return Some((x, x + width));
        }
        x += width;
    }
    None
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetMenuItemRect(
    window: Handle,
    h: Handle,
    n: u32,
    out: *mut Rect,
) -> Bool {
    let (bar, y) = match object::<Window>(window) {
        Some(w) => (Some(w.menu), top(w.style)),
        None => (None, 0),
    };
    let Some(menu) = object::<Menu>(h) else { return fail(1401) };
    if bar.is_some_and(|bar| bar != h) {
        missing("user32.dll!GetMenuItemRect: a pop-up menu's");
        return FALSE;
    }
    let Some((left, right)) = place(menu, n as usize) else { return FALSE };
    // SAFETY: the caller's RECT.
    unsafe { out.write_unaligned(Rect::new(left, y, right, y + BAR)) };
    TRUE
}

/// The bar.
pub fn draw(w: &Window) {
    bar(w, None);
}

/// The bar, one of its items lit.
fn bar(w: &Window, lit: Option<usize>) {
    let dc = screen((0, 0), SCREEN);
    let (face, y) = (GetSysColor(4) as i32, top(w.style));
    let mut x = 0;
    for (i, item) in object::<Menu>(w.menu).map_or(&mut [][..], |m| m.items()).iter().enumerate() {
        let (mut line, mut n) = ([u16::from(b' '); 80], 1);
        line[1..79].iter_mut().zip(letters(item.text.get())).for_each(|(to, c)| {
            (*to, n) = (c, n + 1);
        });
        let (ink, back) = colours(item, lit == Some(i));
        dc.text((x, y), &line[..n + 1], ink, back);
        x += LETTER * (n as i32 + 1);
    }
    dc.fill(Rect::new(x, y, SCREEN.right, y + BAR), face);
}

/// An item's text and what is behind it.
fn colours(item: &Item, lit: bool) -> (u32, i32) {
    let ink = match (item.flags & MF_GRAYED != 0, lit) {
        (true, _) => 17,
        (false, true) => 14,
        (false, false) => 7,
    };
    (GetSysColor(ink), GetSysColor(if lit { 13 } else { 4 }) as i32)
}

// --- Open menus -------------------------------------------------------------------

/// How a person got to the menu.
#[derive(Clone, Copy)]
pub enum Start {
    /// Alt and a letter.
    Letter(u16),
    /// F10: the bar alone.
    Bar,
    /// The pointer's button went down there.
    At((i32, i32)),
}

/// Pop-up menus within each other.
const DEEP: usize = 4;

/// The bar, or a pop-up menu that is open.
#[derive(Clone, Copy)]
struct Level {
    menu: Handle,
    lit: Option<usize>,
    place: Rect,
}

impl Level {
    fn items(&self) -> &'static mut [Item] {
        object::<Menu>(self.menu).map_or(&mut [], |m| m.items())
    }

    /// The item `by` further, over separators and around the end.
    fn step(&mut self, by: isize) {
        let items = self.items();
        let count = items.len() as isize;
        let mut n = match self.lit {
            Some(n) => n as isize,
            None if by > 0 => -1,
            None => 0,
        };
        for _ in 0..count {
            n = (n + by).rem_euclid(count);
            if items[n as usize].flags & MF_SEPARATOR == 0 {
                self.lit = Some(n as usize);
                return;
            }
        }
    }

    /// The item with that letter marked, or with it first.
    fn letter(&self, c: u16) -> Option<usize> {
        let letter = |item: &Item| {
            let text = item.text.get();
            marked(text).or_else(|| text.first().map(|&c| low(c)))
        };
        self.items().iter().position(|item| letter(item) == Some(low(c)))
    }

    /// Which item is there; `Some(None)`: on the menu, but on none.
    fn at(&self, window: &Window, p: (i32, i32)) -> Option<Option<usize>> {
        if !self.place.has(p) {
            return None;
        }
        let menu = object::<Menu>(self.menu)?;
        if self.place.top == top(window.style) && self.menu == window.menu {
            let on = |&n: &usize| place(menu, n).is_some_and(|(l, r)| (l..r).contains(&p.0));
            return Some((0..menu.count).find(on));
        }
        let row = (p.1 - self.place.top) / BAR - 1;
        let item = usize::try_from(row).ok().and_then(|n| self.items().get(n).map(|i| (n, i)));
        Some(item.filter(|(_, i)| i.flags & MF_SEPARATOR == 0).map(|(n, _)| n))
    }

    /// An open pop-up menu: line characters around its items, a column for
    /// checks, and what is behind a tab at the right.
    fn draw(&self) {
        let dc = screen((0, 0), SCREEN);
        let (ink, face) = (GetSysColor(7), GetSysColor(4) as i32);
        let r = self.place;
        let columns = ((r.right - r.left) / LETTER) as usize;
        let edge = |y: i32, [first, middle, last]: [u16; 3]| {
            let mut line = [middle; 80];
            (line[0], line[columns - 1]) = (first, last);
            dc.text((r.left, y), &line[..columns], ink, face);
        };
        edge(r.top, [0x250c, 0x2500, 0x2510]);
        let mut y = r.top + BAR;
        for (n, item) in self.items().iter().enumerate() {
            if item.flags & MF_SEPARATOR != 0 {
                edge(y, [0x251c, 0x2500, 0x2524]);
            } else {
                edge(y, [0x2502, 0x20, 0x2502]);
                let mut line = [u16::from(b' '); 80];
                if item.flags & MF_CHECKED != 0 {
                    line[1] = 0x2022;
                }
                let (left, right) = halves(item);
                line[3..].iter_mut().zip(letters(left)).for_each(|(to, c)| *to = c);
                let from = columns.saturating_sub(4 + letters(right).count());
                line[from..].iter_mut().zip(letters(right)).for_each(|(to, c)| *to = c);
                if item.flags & MF_POPUP != 0 {
                    line[columns - 4] = 0x2192;
                }
                let (ink, back) = colours(item, self.lit == Some(n));
                dc.text((r.left + LETTER, y), &line[..columns - 2], ink, back);
            }
            y += BAR;
        }
        edge(y, [0x2514, 0x2500, 0x2518]);
    }
}

/// An item's text before and after its tab.
fn halves(item: &Item) -> (&[u16], &[u16]) {
    let text = item.text.get();
    let tab = text.iter().position(|&c| c == 9).unwrap_or(text.len());
    (&text[..tab], text.get(tab + 1..).unwrap_or(&[]))
}

/// An open menu: the levels, and the window whose it is.
struct Open {
    window: Handle,
    levels: [Level; DEEP],
    /// How many there are, the bar one of them.
    count: usize,
}

impl Open {
    fn last(&mut self) -> &mut Level {
        &mut self.levels[self.count - 1]
    }

    /// Opens the pop-up menu of the lit item, its first item lit if `first`.
    fn open(&mut self, first: bool) -> bool {
        let from = *self.last();
        let Some((n, item)) = from.lit.and_then(|n| Some((n, from.items().get(n)?))) else {
            return false;
        };
        if item.flags & MF_POPUP == 0 || item.flags & MF_GRAYED != 0 || self.count == DEEP {
            return false;
        }
        let menu = item.id;
        // The program may change the items now.
        SendMessageA(self.window, WM_INITMENUPOPUP, menu, n as isize);
        let mut level = Level { menu, lit: None, place: Rect::default() };
        let wide = |i: &Item| {
            let (left, right) = halves(i);
            let right = letters(right).count();
            letters(left).count() + if right > 0 { right + 2 } else { 0 }
        };
        let widest = level.items().iter().map(wide).max().unwrap_or(0).min(70) as i32;
        let (width, height) = (LETTER * (widest + 8), BAR * (level.items().len() as i32 + 2));
        let (x, y) = if self.count == 1 {
            let x = object::<Menu>(from.menu).and_then(|m| place(m, n)).map_or(0, |p| p.0);
            (x, from.place.bottom)
        } else {
            (from.place.right - LETTER, from.place.top + BAR * n as i32)
        };
        let x = x.min(SCREEN.right - width).max(0);
        let y = y.min(SCREEN.bottom - height).max(0);
        level.place = Rect::new(x, y, x + width, y + height);
        if first {
            level.step(1);
        }
        self.levels[self.count] = level;
        self.count += 1;
        level.draw();
        true
    }

    /// Closes the menus from the `count`th on: what they covered is painted,
    /// and what is still open over it.
    fn close(&mut self, count: usize) {
        if count >= self.count {
            return;
        }
        let mut gone = Rect::default();
        self.levels[count..self.count].iter().for_each(|l| gone = gone.or(&l.place));
        self.count = count;
        uncovered(gone);
        update();
        self.levels[1..count].iter().for_each(Level::draw);
    }

    /// Lights an item of the `n`th menu, the last one after this.
    fn light(&mut self, n: usize, item: Option<usize>) {
        self.close(n + 1);
        if self.levels[n].lit != item {
            self.levels[n].lit = item;
            self.show();
        }
    }

    fn show(&mut self) {
        if self.count > 1 {
            self.last().draw();
        } else if let Some(w) = object::<Window>(self.window) {
            bar(w, self.levels[0].lit);
        }
    }

    /// The bar's item beside, open if one was.
    fn beside(&mut self, by: isize) {
        let was = self.count > 1;
        self.close(1);
        self.levels[0].step(by);
        self.show();
        if was {
            self.open(true);
        }
    }

    /// The lit item, taken: its command if it is one.
    fn take(&mut self) -> Option<Option<usize>> {
        let level = *self.last();
        let item = level.items().get(level.lit?)?;
        if item.flags & MF_POPUP != 0 {
            self.open(true);
            return None;
        }
        // A greyed one is no command, and the menu stays.
        (item.flags & (MF_GRAYED | MF_SEPARATOR) == 0).then_some(Some(item.id))
    }

    /// A key: `Some` when the menu is over, with what was chosen.
    fn key(&mut self, code: u8, char: u32, with: bool) -> Option<Option<usize>> {
        match code {
            // Alt with anything, and F10.
            0x79 => return Some(None),
            0x1b if self.count == 1 => return Some(None),
            0x1b => {
                self.close(self.count - 1);
                self.show();
            }
            0x0d => return self.take(),
            0x26 | 0x28 if self.count == 1 => _ = self.open(true),
            0x26 | 0x28 => {
                self.last().step(if code == 0x26 { -1 } else { 1 });
                self.show();
            }
            0x25 if self.count > 2 => {
                self.close(self.count - 1);
            }
            0x25 => self.beside(-1),
            0x27 if self.count > 1 && self.open(true) => {}
            0x27 => self.beside(1),
            _ if with => return Some(None),
            _ => {
                let n = self.last().letter(char as u16)?;
                self.last().lit = Some(n);
                self.show();
                return self.take();
            }
        }
        None
    }

    /// The pointer: its left button went down or up, or it moved.
    fn pointer(&mut self, p: (i32, i32), down: bool, up: bool) -> Option<Option<usize>> {
        let window = object::<Window>(self.window)?;
        let on = (0..self.count).rev().find_map(|n| Some((n, self.levels[n].at(window, p)?)));
        let Some((n, item)) = on else { return down.then_some(None) };
        // On the bar the same item again closes it; another opens at once.
        if n == 0 {
            let same = item == self.levels[0].lit && self.count > 1;
            return match item {
                Some(_) if down && same => Some(None),
                Some(_) if !same && (down || self.count > 1) => {
                    self.light(0, item);
                    self.open(false);
                    None
                }
                None if down => Some(None),
                _ => None,
            };
        }
        if self.levels[n].lit != item || down {
            self.light(n, item);
            if item.is_some_and(|i| self.levels[n].items()[i].flags & MF_POPUP != 0) {
                self.open(false);
            }
        }
        if up && item.is_some() && n + 1 == self.count { self.take() } else { None }
    }
}

/// The menu of a window, open until something is chosen (WM_COMMAND comes
/// then) or it is left. Meanwhile nothing else happens but painting.
pub fn choose(window: Handle, start: Start) {
    const WM_INITMENU: u32 = 0x116;
    const WM_ENTERMENULOOP: u32 = 0x211;
    const WM_EXITMENULOOP: u32 = 0x212;
    let Some(w) = object::<Window>(window).filter(|w| w.menu != 0) else { return };
    let y = top(w.style);
    let bar = Level { menu: w.menu, lit: None, place: Rect::new(0, y, SCREEN.right, y + BAR) };
    let mut open = Open { window, levels: [bar; DEEP], count: 1 };
    let letter = match start {
        Start::Letter(c) => match bar.letter(c) {
            Some(n) => Some(n),
            None => return, // (Windows beeps.)
        },
        _ => None,
    };
    SendMessageA(window, WM_ENTERMENULOOP, 0, 0);
    SendMessageA(window, WM_INITMENU, w.menu, 0);
    let mut chosen = None;
    match start {
        Start::Letter(_) => {
            open.levels[0].lit = letter;
            open.show();
            chosen = open.take();
        }
        Start::Bar => {
            open.levels[0].step(1);
            open.show();
        }
        Start::At(p) => chosen = open.pointer(p, true, false),
    }
    let chosen = loop {
        if chosen.is_some() || object::<Window>(window).is_none() {
            break chosen.flatten();
        }
        chosen = match wait_event() {
            Event::Key { code, char, alt, control, .. } => open.key(code, char, alt || control),
            Event::Pointer { buttons, x, y, pressed } => {
                let button = buttons & 0x63 == 0;
                open.pointer(point((x, y)), button && pressed, button && !pressed)
            }
            Event::Nothing => None,
        };
        if left() {
            break None;
        }
    };
    open.close(1);
    DrawMenuBar(window);
    SendMessageA(window, WM_EXITMENULOOP, 0, 0);
    if let Some(id) = chosen {
        post(window, WM_COMMAND, id & 0xffff, 0, 0);
    }
}

/// A list to choose from, below or over `r`: the item, or None if it is
/// left.
pub fn pick(menu: Handle, r: Rect, lit: usize) -> Option<usize> {
    let mut level = Level { menu, lit: Some(lit), place: Rect::default() };
    let height = BAR * (level.items().len() as i32 + 2);
    let top = if r.bottom + height > SCREEN.bottom { (r.top - height).max(0) } else { r.bottom };
    level.place = Rect::new(r.left, top, r.right, top + height);
    let chosen = loop {
        level.draw();
        if left() {
            break None;
        }
        match wait_event() {
            Event::Key { code: 0x0d | 0x20, .. } => break level.lit,
            Event::Key { code: 0x1b | 9, .. } => break None,
            Event::Key { code: 0x26, .. } => level.step(-1),
            Event::Key { code: 0x28, .. } => level.step(1),
            Event::Key { .. } | Event::Nothing => {}
            Event::Pointer { buttons, x, y, pressed } => {
                let p = point((x, y));
                let row = usize::try_from((p.1 - top).div_euclid(BAR) - 1).ok();
                let on = row.filter(|&n| level.place.has(p) && n < level.items().len());
                level.lit = on.or(level.lit);
                if buttons & 0x63 == 0 {
                    match on {
                        Some(n) if !pressed => break Some(n),
                        None if pressed => break None,
                        _ => {}
                    }
                }
            }
        }
    };
    uncovered(level.place);
    chosen
}

/// The frame of a pop-up window, below its title bar.
pub fn frame(r: Rect) {
    let dc = screen((0, 0), SCREEN);
    let (ink, face) = (GetSysColor(6), GetSysColor(15) as i32);
    let columns = ((r.right - r.left) / LETTER).clamp(2, 80) as usize;
    for y in (r.top + BAR..r.bottom - BAR).step_by(BAR as usize) {
        dc.text((r.left, y), &[0x2502], ink, face);
        dc.text((r.right - LETTER, y), &[0x2502], ink, face);
    }
    let mut line = [0x2500; 80];
    (line[0], line[columns - 1]) = (0x2514, 0x2518);
    dc.text((r.left, r.bottom - BAR), &line[..columns], ink, face);
}
