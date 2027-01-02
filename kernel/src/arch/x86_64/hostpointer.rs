//! The mouse pointer left to the host (galavm's port, `galavm/src/pointer.rs`
//! has what its words mean): drawn into the screen it would trail the hand
//! by all of the way through this machine; the host draws it at the hand.
//!
//! Asked for only under a hypervisor, as the boot phases' port: on a real
//! PC a port in this range may be the chipset's.

use core::sync::atomic::{AtomicBool, Ordering};

use super::port::Port;
use crate::sync::IrqMutex;

const PORT: u16 = 0x404;
/// What a 32-bit read gives where the host takes the pointer.
const THERE: u32 = u32::from_le_bytes(*b"gala");

static TAKEN: AtomicBool = AtomicBool::new(false);

/// Locked so that a shape's words stay together.
static HOST: IrqMutex<Port<u32>> = IrqMutex::named(
    "arch.host_pointer",
    // SAFETY: galavm's port, or one of a virtual machine where nothing is;
    // neither touches memory. Written only once it answered, and this
    // static is its only user.
    unsafe { Port::new(PORT) },
);

/// Asks whether the host takes the pointer (once, at boot).
pub fn configure() {
    if super::bootphase::has_port() && HOST.lock().read() == THERE {
        TAKEN.store(true, Ordering::Release);
        crate::info!("display: the host draws the pointer");
    }
}

pub fn taken() -> bool {
    TAKEN.load(Ordering::Acquire)
}

/// The word that a shape of this size follows.
fn shape_word((w, h): (u32, u32), (x, y): (u32, u32)) -> Option<u32> {
    let fits = |n: u32| n < 128;
    (w > 0 && h > 0 && fits(w) && fits(h) && fits(x) && fits(y))
        .then_some(1 << 30 | w | h << 7 | x << 14 | y << 21)
}

fn place_word(at: Option<(u32, u32)>, by_mouse: bool) -> u32 {
    at.map_or(0, |(x, y)| 1 << 31 | u32::from(by_mouse) << 30 | x.min(0x7fff) | y.min(0x7fff) << 15)
}

/// What the pointer looks like: rows of `size.0` pixels from the top,
/// 0xAARRGGBB, pointing at `hot`.
pub fn shape(size: (u32, u32), hot: (u32, u32), pixels: impl ExactSizeIterator<Item = u32>) {
    let Some(word) = shape_word(size, hot) else { return };
    if pixels.len() != (size.0 * size.1) as usize {
        return;
    }
    let mut port = HOST.lock();
    port.write(word);
    pixels.for_each(|p| port.write(p));
}

/// Where it points, and whether the machine's own mouse put it there; None:
/// the desktop draws it from now on.
pub fn place(at: Option<(u32, u32)>, by_mouse: bool) {
    HOST.lock().write(place_word(at, by_mouse));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_are_galavms() {
        assert_eq!(shape_word((2, 2), (1, 0)), Some(0x4000_4102));
        assert_eq!(shape_word((14, 21), (0, 0)), Some(0x4000_0a8e));
        for bad in [(0, 1), (128, 1), (1, 200)] {
            assert_eq!(shape_word(bad, (0, 0)), None);
        }
        assert_eq!(place_word(Some((300, 5)), true), 0xc002_812c);
        assert_eq!(place_word(Some((1, 2)), false), 0x8001_0001);
        assert_eq!(place_word(None, true), 0);
    }
}
