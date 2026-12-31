//! Menus: their items, and the bar on the monitor's first row of text. The
//! texts stand at whole characters of the monitor's font, so that a bar
//! costs no RAM for pixels.

use crate::gdi32::{GetSysColor, Rect, screen};
use crate::object::Text;
use crate::string::bytes;
use crate::user32::{SCREEN, Window};
use crate::*;

/// The bar's height, a row of the monitor's font.
pub const BAR: i32 = 16;
const LETTER: i32 = 8;
const MOST: usize = 32;

const MF_GRAYED: u32 = 3; // MF_GRAYED | MF_DISABLED
const MF_CHECKED: u32 = 8;
const MF_POPUP: u32 = 0x10;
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
fn letters(text: &[u16]) -> impl Iterator<Item = u16> + '_ {
    let mut marked = false;
    text.iter().copied().filter(move |&c| {
        marked = c == u16::from(b'&') && !marked;
        !marked
    })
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
    let bar = object::<Window>(window).map(|w| w.menu);
    let Some(menu) = object::<Menu>(h) else { return fail(1401) };
    if bar.is_some_and(|bar| bar != h) {
        missing("user32.dll!GetMenuItemRect: a pop-up menu's");
        return FALSE;
    }
    let Some((left, right)) = place(menu, n as usize) else { return FALSE };
    // SAFETY: the caller's RECT.
    unsafe { out.write_unaligned(Rect::new(left, 0, right, BAR)) };
    TRUE
}

/// The bar: its items, and the window's title at the right.
pub fn draw(w: &Window) {
    let dc = screen((0, 0), SCREEN);
    let face = GetSysColor(4) as i32;
    dc.fill(Rect::new(0, 0, SCREEN.right, BAR), face);
    let mut x = 0;
    let say = |x: i32, text: &mut dyn Iterator<Item = u16>, ink: i32| {
        let (mut line, mut n) = ([0u16; 80], 0);
        line.iter_mut().zip(text).for_each(|(to, c)| (*to, n) = (c, n + 1));
        dc.text((x, 0), &line[..n], GetSysColor(ink), face);
        n as i32
    };
    for item in object::<Menu>(w.menu).map_or(&mut [][..], |m| m.items()) {
        let ink = if item.flags & MF_GRAYED != 0 { 17 } else { 7 };
        x += LETTER * (say(x + LETTER, &mut letters(item.text.get()), ink) + 2);
    }
    let title = w.text.get();
    let at = SCREEN.right - LETTER * (title.len() as i32 + 1);
    if at >= x {
        say(at, &mut title.iter().copied(), 16);
    }
}
