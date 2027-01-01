//! The title bar of a program without a window of its own, on the monitor's
//! row above the text: its name, or the title it gives its terminal, and
//! an X. A program with a window draws its own (user/micro_kernel32).
//!
//! The X, pressed with the pointer, and Alt+F4 close the terminal's window,
//! which programs hear of as from Windows' console (CTRL_CLOSE_EVENT) and
//! as from a terminal on Linux (SIGHUP). `Watch` finds the two in what the
//! terminal sends. A program gets those bytes, too: one that has only seen
//! ESC cannot be kept waiting for what may follow.

use crate::COLUMNS;
use crate::dvi::BORDER;

/// The first of the X's three columns; the bar's last ones.
pub const X: usize = COLUMNS - 3;
/// Those of the title.
pub const TEXT: core::ops::Range<usize> = 1..X - 1;

/// Alt+F4, or a press on the X: `ESC [ 1 ; 3 S` and xterm's SGR report
/// with pixels for places, `ESC [ < 0 ; x ; y M`.
#[derive(Clone, Copy)]
pub struct Watch {
    /// How much of a sequence there was: ESC, `[` and more.
    seen: u8,
    pointer: bool,
    args: [u16; 3],
    at: usize,
}

impl Watch {
    pub const NEW: Self = Watch { seen: 0, pointer: false, args: [0; 3], at: 0 };

    /// Whether this byte ends one of the two.
    pub fn closes(&mut self, b: u8) -> bool {
        match (self.seen, b) {
            (_, 0x1b) => *self = Watch { seen: 1, ..Watch::NEW },
            (1, b'[') => self.seen = 2,
            (2, b'<') => (self.seen, self.pointer) = (3, true),
            (2 | 3, b'0'..=b'9') => {
                self.seen = 3;
                if let Some(a) = self.args.get_mut(self.at) {
                    *a = a.saturating_mul(10).saturating_add(u16::from(b - b'0'));
                }
            }
            (3, b';') => self.at = self.at.saturating_add(1),
            (3, _) => {
                self.seen = 0;
                let [a, x, y] = self.args;
                return match (self.pointer, b, self.at) {
                    (false, b'S', 1) => (a, x) == (1, 3),
                    (true, b'M', 2) => {
                        let (x, y) = (usize::from(x), usize::from(y));
                        a == 0 && x > 8 * X && x <= 8 * COLUMNS && y > BORDER && y <= BORDER + 16
                    }
                    _ => false,
                };
            }
            _ => self.seen = 0,
        }
        false
    }
}
