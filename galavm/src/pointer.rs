//! The mouse pointer as a thing of its own (ARCHITECTURE "galavm", "The
//! pointer"). Drawn into the picture it trails the hand by all of the way
//! there and back: input, guest, picture, line. So the guest does not draw
//! it but says what it looks like and where it is, and whoever moves it
//! sees it at their own hand, drawn by their own computer. For everybody
//! else `screen` draws it into their picture.
//!
//! The guest says so at a port, 32 bits at a time
//! (`kernel/src/arch/x86_64/hostpointer.rs`). Read, it gives "gala": the
//! pointer may be left to the host. Written, a word is
//!
//! - bit 31: the pointer is at x (bits 0-14) and y (15-29); bit 30: the
//!   machine's own mouse moved it there;
//! - bit 30 alone: a new shape, its width (bits 0-6), its height (7-13)
//!   and its hot spot (14-20, 21-27); its pixels follow, a word each, rows
//!   from the top, 0xAARRGGBB, colours not multiplied by alpha;
//! - 0: the guest draws the pointer itself, as before its first word.

use std::sync::Arc;

use crate::input::Input;
use crate::screen::Screen;

pub const PORT: u16 = 0x404;
/// What the port reads as.
pub const THERE: u32 = u32::from_le_bytes(*b"gala");

const AT: u32 = 1 << 31;
const BY_MOUSE: u32 = 1 << 30;
const SHAPE: u32 = 1 << 30;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Shape {
    pub width: u32,
    pub height: u32,
    /// The pixel that points.
    pub hot: (u32, u32),
    /// 0xAARRGGBB, rows from the top.
    pub pixels: Vec<u32>,
}

impl Shape {
    /// Pixel (x, y), nothing outside.
    pub fn pixel(&self, x: u32, y: u32) -> u32 {
        if x < self.width && y < self.height {
            self.pixels[(y * self.width + x) as usize]
        } else {
            0
        }
    }

    /// `side` x `side` pixels of it, the rest nothing: some clients take
    /// pointers of one size only.
    pub fn square(&self, side: u32) -> Vec<u32> {
        (0..side * side).map(|i| self.pixel(i % side, i / side)).collect()
    }
}

/// `argb` over `below`, as the guest's desktop blends (`paint::blend`).
pub fn over(below: u32, argb: u32) -> u32 {
    let alpha = argb >> 24;
    let mix = |shift: u32| {
        let (b, a) = (below >> shift & 0xff, argb >> shift & 0xff);
        ((b * (255 - alpha) + a * alpha) / 255) << shift
    };
    mix(16) | mix(8) | mix(0)
}

/// The port's other side.
pub struct Port {
    screen: Arc<Screen>,
    input: Arc<Input>,
    /// A shape whose pixels are still coming.
    coming: Option<Shape>,
    shape: Arc<Shape>,
}

impl Port {
    pub fn new(screen: Arc<Screen>, input: Arc<Input>) -> Port {
        Port { screen, input, coming: None, shape: Arc::default() }
    }

    /// A word of the guest's; a line for the log, when there is something
    /// to say.
    pub fn write(&mut self, word: u32) -> Option<String> {
        if let Some(mut s) = self.coming.take() {
            s.pixels.push(word);
            if s.pixels.len() < (s.width * s.height) as usize {
                self.coming = Some(s);
                return None;
            }
            self.shape = Arc::new(s);
            return Some(format!(
                "galavm: pointer: the guest leaves it to whoever shows the screen, {}x{}, pointing at {:?}",
                self.shape.width, self.shape.height, self.shape.hot
            ));
        }
        if word & AT != 0 {
            let (x, y) = (word & 0x7fff, word >> 15 & 0x7fff);
            if word & BY_MOUSE == 0 {
                // It is not where whoever moved it last left it.
                self.input.lose_pointer();
            }
            self.screen.set_pointer(Some((self.shape.clone(), x, y)));
        } else if word & SHAPE != 0 {
            let part = |at: u32| word >> at & 0x7f;
            let (width, height, hot) = (part(0), part(7), (part(14), part(21)));
            if width == 0 || height == 0 {
                return Some(format!("galavm: pointer: a shape of {width}x{height}, ignored"));
            }
            self.coming = Some(Shape { width, height, hot, pixels: Vec::new() });
        } else if word == 0 {
            self.screen.set_pointer(None);
            return Some("galavm: pointer: the guest draws it itself from now on".into());
        } else {
            return Some(format!("galavm: pointer: {word:#x} means nothing, ignored"));
        }
        None
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::screen::Mode;

    /// The words that say a 2 x 2 shape pointing at its (1, 0): white,
    /// half black; nothing, red.
    pub const SMALL: [u32; 5] =
        [SHAPE | 2 | 2 << 7 | 1 << 14, 0xffff_ffff, 0x8000_0000, 0, 0xffff_0000];
    pub fn at(x: u32, y: u32, by_mouse: bool) -> u32 {
        AT | x | y << 15 | if by_mouse { BY_MOUSE } else { 0 }
    }

    #[test]
    fn the_guest_says_what_and_where() {
        let mode = Mode { width: 320, height: 320 };
        let bytes = vec![0u8; mode.bytes() as usize];
        let screen = Arc::new(Screen::new(mode, Box::new(bytes)).unwrap());
        let input = Arc::new(Input::new(mode));
        input.command(0xd4);
        input.write(0xf4);
        let mut p = Port::new(screen.clone(), input.clone());
        for (n, word) in SMALL.into_iter().enumerate() {
            assert_eq!(p.write(word).is_some(), n == 4);
        }
        assert!(screen.pointer().is_none(), "a shape is nowhere yet");
        input.point_at(7, 300, 5);
        assert_eq!(p.write(at(300, 5, true)), None);
        let (shape, x, y) = screen.pointer().unwrap();
        assert_eq!((x, y, shape.hot, shape.pixel(1, 1)), (300, 5, (1, 0), 0xffff_0000));
        assert_eq!(shape.square(3), [!0, 0x8000_0000, 0, 0, 0xffff_0000, 0, 0, 0, 0]);
        assert!(input.holds(7));
        // Something else moved it: it is at nobody's hand.
        assert_eq!(p.write(at(1, 2, false)), None);
        assert!(!input.holds(7));
        // Nonsense is said, and the guest may take it back.
        assert!(p.write(SHAPE).is_some() && p.write(5).is_some());
        assert!(p.write(0).is_some());
        assert!(screen.pointer().is_none());
    }

    #[test]
    fn blends_as_the_guest_does() {
        assert_eq!(over(0x12_3456, 0xffab_cdef), 0xab_cdef);
        assert_eq!(over(0x12_3456, 0x00ff_ffff), 0x12_3456);
        assert_eq!(over(0xff_8000, 70 << 24), (185 << 16) | ((128 * 185 / 255) << 8));
    }
}
