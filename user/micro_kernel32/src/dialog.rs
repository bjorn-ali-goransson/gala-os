//! Dialogs and Windows' own controls.

use crate::gdi32::{GetSysColor, Rect, screen};
use crate::object::Text;
use crate::string::bytes;
use crate::user32::*;
use crate::*;

/// A line of text on the window's background.
fn line(h: Handle, w: &Window) {
    let r = client(h);
    let dc = screen((r.left, r.top), visible(h));
    let face = GetSysColor(15) as i32;
    dc.fill(area(h), face);
    dc.text((0, 0), w.text.get(), 0, face);
}

/// A control that shows its text, and lets the pointer through.
pub fn shows(h: Handle, message: u32, w: usize, l: isize) -> isize {
    let Some(window) = object::<Window>(h) else { return 0 };
    match message {
        0x84 => -1,
        WM_PAINT => {
            window.invalid = Rect::default();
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

pub unsafe extern "system" fn static_text(h: Handle, message: u32, w: usize, l: isize) -> isize {
    shows(h, message, w, l)
}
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
    DefDlgProcA(Handle, u32, usize, isize) -> 0;
    GetDlgItemTextA(Handle, i32, *mut u8, i32) -> 0;
    IsDialogMessageA(Handle, *mut u8) -> 0;
    IsDlgButtonChecked(Handle, i32) -> 0;
    SendDlgItemMessageA(Handle, i32, u32, usize, isize) -> 0;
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
