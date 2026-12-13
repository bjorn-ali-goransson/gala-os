//! UAC's consent prompt as the desktop shell draws it (`nt::elevate`
//! asks): "Do you want to allow this app from an unknown publisher to
//! make changes to your device?", the program's name, where it is, and
//! Yes and No. While it is up the desktop is dimmed behind it and every
//! key and click goes to it alone (Windows shows it on the secure
//! desktop, which no program's input reaches); input a program injects
//! is refused (`inject`). Keys: Left and Right (or Tab) move the focus,
//! which starts on No; Enter or Space answers with the focused button,
//! Y yes, N or Esc no. A click answers with the button it was pressed
//! and released on.
//!
//! This is the model and its pixels; the desktop composes them above
//! everything but the pointer (`Desktop::compose`) and hands the answer
//! to `nt::elevate` outside its lock.

use super::paint::{Canvas, Font};
use super::{ACCENT, Rect, TEXT, TEXT_DIM};

/// The dialog's size.
pub const W: i64 = 456;
pub const H: i64 = 262;
/// The band at its top ("User Account Control"): the amber Windows
/// gives a program from an unknown publisher.
pub const BAND: u32 = 0x00_f9_c7_4f;
const BAND_H: i64 = 44;
const BODY: u32 = 0x00_f9_f9_f9;
const BORDER: u32 = 0x00_c8_c8_c8;
/// No: light, outlined; the focus is a dark ring outside a button.
const NO_FILL: u32 = 0x00_fd_fd_fd;
const NO_PRESSED: u32 = 0x00_e6_e6_e6;
const YES_PRESSED: u32 = 0x00_00_4a_90;
/// The buttons, relative to the dialog.
pub const YES: Rect = Rect { x: 20, y: 208, w: 202, h: 32 };
pub const NO: Rect = Rect { x: 234, y: 208, w: 202, h: 32 };
/// The longest name and path shown (ASCII; longer ones are cut, the
/// drawing ends them with "...").
const NAME: usize = 64;
const PATH: usize = 160;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Yes,
    No,
}

/// A prompt on the screen: which request (`nt::elevate`'s id), what it
/// names, the focus and the button a press went down on, and its pixels
/// (rendered again when `dirty`).
pub struct Prompt {
    pub id: u64,
    name: [u8; NAME],
    name_len: usize,
    path: [u8; PATH],
    path_len: usize,
    pub focus: Choice,
    pressed: Option<Choice>,
    pub canvas: Option<Canvas>,
    pub dirty: bool,
}

impl Prompt {
    /// The prompt for request `id`: the program at `path` (its file name
    /// is the name shown).
    pub fn new(id: u64, path: &str) -> Prompt {
        let name = path.rsplit('\\').next().unwrap_or(path);
        let mut p = Prompt {
            id,
            name: [0; NAME],
            name_len: 0,
            path: [0; PATH],
            path_len: 0,
            focus: Choice::No,
            pressed: None,
            canvas: None,
            dirty: true,
        };
        p.name_len = copy_ascii(&mut p.name, name);
        p.path_len = copy_ascii(&mut p.path, path);
        p
    }

    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }

    /// A key: the answer, if it gives one.
    pub fn key(&mut self, vk: u8, down: bool) -> Option<bool> {
        if !down {
            return None;
        }
        match vk {
            0x25 => self.set_focus(Choice::Yes),
            0x27 => self.set_focus(Choice::No),
            0x09 => self.set_focus(match self.focus {
                Choice::Yes => Choice::No,
                Choice::No => Choice::Yes,
            }),
            0x0d | 0x20 => return Some(self.focus == Choice::Yes),
            b'Y' => return Some(true),
            b'N' | 0x1b => return Some(false),
            _ => {}
        }
        None
    }

    /// The left button at (x, y) in the dialog went down (`pressed`) or
    /// up (`released`): the answer, when it is released on the button it
    /// was pressed on.
    pub fn pointer(&mut self, x: i64, y: i64, pressed: bool, released: bool) -> Option<bool> {
        let at = button_at(x, y);
        if pressed {
            self.pressed = at;
            if let Some(b) = at {
                self.focus = b;
            }
            self.dirty = true;
        }
        if released {
            let was = self.pressed.take();
            self.dirty = true;
            if was.is_some() && was == at {
                return Some(was == Some(Choice::Yes));
            }
        }
        None
    }

    fn set_focus(&mut self, to: Choice) {
        if self.focus != to {
            self.focus = to;
            self.dirty = true;
        }
    }

    /// The dialog's pixels (ARGB; its rounded corners transparent).
    pub fn render(&self) -> Option<Canvas> {
        let mut c = Canvas::new(W, H, 0)?;
        c.round_rect(0, 0, W, H, 8, BORDER, BORDER, 255);
        c.round_rect(1, 1, W - 2, H - 2, 7, BODY, BODY, 255);
        // The band: square at its foot.
        c.round_rect(1, 1, W - 2, BAND_H, 7, BAND, BAND, 255);
        c.round_rect(1, BAND_H - 8, W - 2, 8, 0, BAND, BAND, 255);
        let right = W - 20;
        c.text(20, 14, "User Account Control".chars(), TEXT, Font::Ui12, right);
        let question = Font::Ui14Semibold;
        c.text(20, 60, "Do you want to allow this app from an".chars(), TEXT, question, right);
        c.text(20, 82, "unknown publisher to make changes to".chars(), TEXT, question, right);
        c.text(20, 104, "your device?".chars(), TEXT, question, right);
        c.text(20, 136, self.name().chars(), TEXT, Font::Ui14Semibold, right);
        c.text(20, 162, "Publisher: Unknown".chars(), TEXT_DIM, Font::Ui12, right);
        let path = core::str::from_utf8(&self.path[..self.path_len]).unwrap_or("");
        let at = c.text(20, 180, "Program location: ".chars(), TEXT_DIM, Font::Ui12, right);
        c.text(at, 180, path.chars(), TEXT_DIM, Font::Ui12, right);
        for (b, r, label) in [(Choice::Yes, YES, "Yes"), (Choice::No, NO, "No")] {
            let pressed = self.pressed == Some(b);
            let (fill, ink) = match (b, pressed) {
                (Choice::Yes, false) => (ACCENT, 0x00ff_ffff),
                (Choice::Yes, true) => (YES_PRESSED, 0x00ff_ffff),
                (Choice::No, false) => (NO_FILL, TEXT),
                (Choice::No, true) => (NO_PRESSED, TEXT),
            };
            if self.focus == b {
                c.round_rect(r.x - 3, r.y - 3, r.w + 6, r.h + 6, 7, TEXT, TEXT, 255);
                c.round_rect(r.x - 1, r.y - 1, r.w + 2, r.h + 2, 5, BODY, BODY, 255);
            }
            c.round_rect(r.x, r.y, r.w, r.h, 4, fill, fill, 255);
            if b == Choice::No {
                c.round_outline(r.x, r.y, r.w, r.h, 4, BORDER, 255);
            }
            let w = Font::Ui12.measure(label.chars());
            let y = r.y + (r.h - Font::Ui12.height()) / 2;
            c.text(r.x + (r.w - w) / 2, y, label.chars(), ink, Font::Ui12, r.x + r.w);
        }
        Some(c)
    }
}

/// The button at (x, y) in the dialog.
pub fn button_at(x: i64, y: i64) -> Option<Choice> {
    if YES.contains(x, y) {
        Some(Choice::Yes)
    } else if NO.contains(x, y) {
        Some(Choice::No)
    } else {
        None
    }
}

/// Where the dialog is on a `sw` x `sh` screen: in its middle.
pub fn rect(sw: i64, sh: i64) -> Rect {
    Rect { x: (sw - W) / 2, y: (sh - H) / 2, w: W, h: H }
}

/// `s` into `buf`, other than ASCII as '?': how many bytes.
fn copy_ascii(buf: &mut [u8], s: &str) -> usize {
    let mut n = 0;
    for (slot, b) in buf.iter_mut().zip(s.bytes()) {
        *slot = if b.is_ascii() && !b.is_ascii_control() { b } else { b'?' };
        n += 1;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_focus_starts_on_no_and_the_keys_answer() {
        let mut p = Prompt::new(7, "C:\\gala\\runas_test.exe");
        assert_eq!(p.name(), "runas_test.exe");
        assert_eq!(p.focus, Choice::No);
        assert_eq!(p.key(0x0d, true), Some(false), "Enter on No");
        assert_eq!(p.key(0x25, true), None);
        assert_eq!(p.focus, Choice::Yes);
        assert_eq!(p.key(0x0d, false), None, "a release answers nothing");
        assert_eq!(p.key(0x0d, true), Some(true), "Enter on Yes");
        assert_eq!(p.key(0x09, true), None);
        assert_eq!(p.focus, Choice::No, "Tab moves it back");
        assert_eq!(p.key(b'Y', true), Some(true));
        assert_eq!(p.key(b'N', true), Some(false));
        assert_eq!(p.key(0x1b, true), Some(false), "Esc is no");
        assert_eq!(p.key(b'A', true), None);
    }

    #[test]
    fn a_click_answers_with_the_button_it_was_pressed_and_released_on() {
        let mut p = Prompt::new(1, "C:\\x.exe");
        let (yx, yy) = (YES.x + 5, YES.y + 5);
        let (nx, ny) = (NO.x + 5, NO.y + 5);
        assert_eq!(p.pointer(yx, yy, true, false), None);
        assert_eq!(p.focus, Choice::Yes);
        assert_eq!(p.pointer(nx, ny, false, true), None, "released on another button");
        assert_eq!(p.pointer(nx, ny, true, false), None);
        assert_eq!(p.pointer(nx, ny, false, true), Some(false));
        assert_eq!(p.pointer(yx, yy, true, true), Some(true));
        assert_eq!(p.pointer(5, 5, true, true), None, "outside the buttons");
    }

    #[test]
    fn the_dialog_is_drawn_in_the_middle_with_its_band_and_buttons() {
        let r = rect(1280, 800);
        assert_eq!((r.x, r.y), ((1280 - W) / 2, (800 - H) / 2));
        let c = Prompt::new(1, "C:\\gala\\gala.exe").render().unwrap();
        assert_eq!(c.get(W / 2, 4) & 0x00ff_ffff, BAND);
        assert_eq!(c.get(YES.x + 4, YES.y + 4) & 0x00ff_ffff, ACCENT);
        assert_eq!(c.get(NO.x + 4, NO.y + 4) & 0x00ff_ffff, NO_FILL);
        assert_eq!(c.get(0, 0) >> 24, 0, "a rounded corner");
        // The focus ring around No.
        assert_eq!(c.get(NO.x - 2, NO.y + NO.h / 2) & 0x00ff_ffff, TEXT);
    }
}
