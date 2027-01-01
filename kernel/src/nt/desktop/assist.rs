//! Remote assistance (ROADMAP RS B6; ARCHITECTURE "Remote sessions from
//! a browser"): someone the owner let in with `gala remote allow` sees
//! and controls the console session's own desktop, the one on the
//! machine's screen, while it stays there. The desktop keeps showing on
//! the Console presenter and also writes what it shows into a frame in
//! memory (`Assist::frame`, a Remote frame's twin: the area changed since
//! it was last asked), which the RDP server reads with GalaSession's
//! SESSION_DAMAGE and SESSION_FRAME and sends to the helper; the helper's
//! keyboard and mouse come back as SESSION_INPUT, beside the machine's
//! own (one pointer, one focus: whoever moves last). While it lasts a
//! banner at the top of the screen says who is connected and that they
//! see and control it, with an End button: the owner's click on it ends
//! the assistance (the RDP server sees the frame go and closes the
//! connection). The helper never answers UAC's prompt (`inject`).
//!
//! This is the model and the banner's pixels; the desktop composes the
//! banner above the windows (`Desktop::compose`) and hands the frame to
//! the RDP server.

use super::paint::{Canvas, Font};
use super::present::Frame;
use super::{Rect, TEXT};

/// The banner's height and its End button's size, relative to it.
pub const H: i64 = 36;
const BUTTON_W: i64 = 72;
const BUTTON_H: i64 = 24;
const PAD: i64 = 14;
/// Amber, as Windows marks a session someone else watches; dark ink.
pub const BAND: u32 = 0x00_f9_c7_4f;
const BORDER: u32 = 0x00_c8_9a_2a;
const BUTTON: u32 = 0x00_fd_fd_fd;
const BUTTON_PRESSED: u32 = 0x00_e6_e6_e6;
/// The longest helper name shown (ASCII; others as '?').
pub const NAME: usize = 64;

/// A helper's name, copied (for the log outside the desktop's lock).
#[derive(Clone, Copy)]
pub struct Name([u8; NAME], usize);

impl Name {
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0[..self.1]).unwrap_or("")
    }
}

/// The assistance under way on a desktop.
pub struct Assist {
    /// What the helper is sent: the screen's pixels, as the Console
    /// presenter shows them, with the area changed since last asked.
    pub frame: Frame,
    name: [u8; NAME],
    name_len: usize,
    /// The left button went down on End (and is not up yet).
    pub pressed: bool,
    pub canvas: Option<Canvas>,
    pub dirty: bool,
    /// The banner's width, measured once: `rect` is asked for every
    /// pixel composed (`Desktop::compose`), and measuring the text there
    /// made a whole screen's composition take minutes.
    width: i64,
}

impl Assist {
    pub fn new(frame: Frame, helper: &str) -> Assist {
        let mut a = Assist {
            frame,
            name: [0; NAME],
            name_len: 0,
            pressed: false,
            canvas: None,
            dirty: true,
            width: 0,
        };
        for (slot, b) in a.name.iter_mut().zip(helper.bytes()) {
            // What no account name holds either (and the JSON of the
            // events would need escaped) as '?' too.
            let plain = b.is_ascii() && !b.is_ascii_control() && b != b'"' && b != b'\\';
            *slot = if plain { b } else { b'?' };
            a.name_len += 1;
        }
        a.width = a.measure();
        a
    }

    /// Who is connected (the RDP logon's user).
    pub fn helper(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }

    pub fn name(&self) -> Name {
        Name(self.name, self.name_len)
    }

    /// What the banner says.
    fn text(&self) -> [&str; 3] {
        ["Remote session: ", self.helper(), " is connected and sees and controls this screen"]
    }

    /// The banner's width (`width`).
    fn measure(&self) -> i64 {
        let w: i64 = self.text().iter().enumerate().map(|(i, s)| font(i).measure(s.chars())).sum();
        PAD + w + PAD + BUTTON_W + (H - BUTTON_H) / 2
    }

    /// Where the banner is on a screen `sw` wide: centred at its top.
    pub fn rect(&self, sw: i64) -> Rect {
        let w = self.width.min(sw);
        Rect { x: (sw - w) / 2, y: 0, w, h: H }
    }

    /// The End button, relative to the banner.
    pub fn end_button(&self, sw: i64) -> Rect {
        let w = self.rect(sw).w;
        let gap = (H - BUTTON_H) / 2;
        Rect { x: w - gap - BUTTON_W, y: gap, w: BUTTON_W, h: BUTTON_H }
    }

    /// The left button at (x, y) of the banner went down (`pressed`) or
    /// up (`released`): whether that ends the assistance (released on End
    /// after it went down there).
    pub fn pointer(&mut self, sw: i64, x: i64, y: i64, pressed: bool, released: bool) -> bool {
        let on = self.end_button(sw).contains(x, y);
        let mut end = false;
        if pressed && on {
            self.pressed = true;
            self.dirty = true;
        }
        if released && self.pressed {
            self.pressed = false;
            self.dirty = true;
            end = on;
        }
        end
    }

    /// The banner's pixels on a screen `sw` wide (ARGB).
    pub fn render(&self, sw: i64) -> Option<Canvas> {
        let r = self.rect(sw);
        let mut c = Canvas::new(r.w, r.h, 0)?;
        // Square at the screen's top edge, rounded below.
        c.round_rect(0, 0, r.w, r.h, 6, BORDER, BORDER, 255);
        c.round_rect(1, 0, r.w - 2, r.h - 1, 5, BAND, BAND, 255);
        c.round_rect(0, 0, r.w, 8, 0, BAND, BAND, 255);
        let b = self.end_button(sw);
        let mut x = PAD;
        for (i, part) in self.text().iter().enumerate() {
            let f = font(i);
            x = c.text(x, (H - f.height()) / 2, part.chars(), TEXT, f, b.x - PAD);
        }
        let fill = if self.pressed { BUTTON_PRESSED } else { BUTTON };
        c.round_rect(b.x, b.y, b.w, b.h, 4, fill, fill, 255);
        c.round_outline(b.x, b.y, b.w, b.h, 4, BORDER, 255);
        let w = Font::Ui12.measure("End".chars());
        c.text(
            b.x + (b.w - w) / 2,
            b.y + (b.h - Font::Ui12.height()) / 2,
            "End".chars(),
            TEXT,
            Font::Ui12,
            b.x + b.w,
        );
        Some(c)
    }
}

/// The banner's text's parts' fonts: the helper's name stands out.
fn font(part: usize) -> Font {
    if part == 1 { Font::Ui14Semibold } else { Font::Ui12 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_banner_names_the_helper_and_end_ends_it_when_released_on_it() {
        let mut a = Assist::new(Frame::new(64, 64).unwrap(), "galatest\u{7}é\"");
        assert_eq!(a.helper(), "galatest????", "control, non-ASCII and quote bytes as '?'");
        let sw = 1280;
        let r = a.rect(sw);
        assert_eq!((r.y, r.h), (0, H));
        assert_eq!(r.x, (sw - r.w) / 2, "centred");
        let b = a.end_button(sw);
        assert!(b.x + b.w < r.w && b.x > r.w / 2, "End at the banner's right");
        let (ex, ey) = (b.x + 4, b.y + 4);
        assert!(!a.pointer(sw, ex, ey, true, false));
        assert!(a.pressed);
        assert!(!a.pointer(sw, 5, 5, false, true), "released elsewhere");
        assert!(!a.pressed);
        assert!(!a.pointer(sw, 5, 5, true, false), "a press on the text");
        assert!(!a.pointer(sw, ex, ey, false, true), "released on End without a press there");
        assert!(!a.pointer(sw, ex, ey, true, false));
        assert!(a.pointer(sw, ex, ey, false, true));
        let c = a.render(sw).unwrap();
        assert_eq!(c.get(r.w / 3, 2) & 0x00ff_ffff, BAND);
        assert_eq!(c.get(b.x + 2, b.y + b.h / 2) & 0x00ff_ffff, BUTTON);
        // A narrow screen: the banner fits it.
        assert_eq!(a.rect(200).w, 200);
    }
}
