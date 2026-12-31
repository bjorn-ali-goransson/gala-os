//! Keys and the pointer, as the terminal sends them (gala micro's keyboards
//! speak one language, whatever they are): bytes in, window messages out.
//!
//! The pointer is an SGR report with pixels for places (xterm's mode 1016),
//! `ESC [ < buttons ; x ; y M` (`m`: let go).

/// What was typed or pointed at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Key {
        code: u8,
        char: u32,
        extended: bool,
        shift: bool,
        alt: bool,
        control: bool,
    },
    Pointer {
        buttons: u8,
        x: i32,
        y: i32,
        pressed: bool,
    },
    /// What means nothing here.
    Nothing,
}

/// The virtual key of a character on a US keyboard, and whether with Shift.
fn key_of(c: u32) -> (u8, bool) {
    let Ok(b) = u8::try_from(c) else { return (0, false) };
    let of = |keys: &[u8], first: u8| keys.iter().position(|&k| k == b).map(|n| first + n as u8);
    match b {
        b'a'..=b'z' => (b - 32, false),
        b'A'..=b'Z' => (b, true),
        b'0'..=b'9' | b' ' => (b, false),
        _ => {
            if let Some(code) = of(b")!@#$%^&*(", b'0') {
                (code, true)
            } else if let Some(code) = of(b";=,-./`", 0xba) {
                (code, false)
            } else if let Some(code) = of(b":+<_>?~", 0xba) {
                (code, true)
            } else if let Some(code) = of(b"[\\]'", 0xdb) {
                (code, false)
            } else {
                of(b"{|}\"", 0xdb).map_or((0, false), |code| (code, true))
            }
        }
    }
}

fn character(c: u32, with_alt: bool) -> Event {
    let (code, char, shift, control) = match c {
        8 | 0x7f => (8, 8, false, false),
        9 => (9, 9, false, false),
        10 | 13 => (13, 13, false, false),
        27 => (27, 27, false, false),
        1..=26 => (c as u8 + 0x40, c, false, true),
        _ => {
            let (code, shift) = key_of(c);
            (code, c, shift, false)
        }
    };
    Event::Key { code, char, extended: false, shift, alt: with_alt, control }
}

/// A key without a character: its code and whether it is one of the
/// extended keys.
fn special(end: u8, n: u32) -> Option<(u8, bool)> {
    Some(match (end, n) {
        (b'A', _) => (0x26, true),
        (b'B', _) => (0x28, true),
        (b'C', _) => (0x27, true),
        (b'D', _) => (0x25, true),
        (b'H', _) | (b'~', 1 | 7) => (0x24, true),
        (b'F', _) | (b'~', 4 | 8) => (0x23, true),
        (b'~', 2) => (0x2d, true),
        (b'~', 3) => (0x2e, true),
        (b'~', 5) => (0x21, true),
        (b'~', 6) => (0x22, true),
        (b'P'..=b'S', _) => (0x70 + end - b'P', false),
        (b'~', 11..=15) => (0x70 + n as u8 - 11, false),
        (b'~', 17..=21) => (0x75 + n as u8 - 17, false),
        (b'~', 23 | 24) => (0x7a + n as u8 - 23, false),
        (b'Z', _) => (9, false),
        _ => return None,
    })
}

/// The first event of `bytes` and how many it took; None: it is not all
/// there yet. `last`: nothing more came for a while.
pub fn event(bytes: &[u8], last: bool) -> Option<(Event, usize)> {
    let &first = bytes.first()?;
    if first != 0x1b {
        let count = match first {
            0..=0xc1 => 1,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            _ => 4,
        };
        let Some(text) = bytes.get(..count) else {
            return last.then_some((Event::Nothing, bytes.len()));
        };
        let c = core::str::from_utf8(text).ok().and_then(|t| t.chars().next());
        return Some(c.map_or((Event::Nothing, 1), |c| (character(c.into(), false), count)));
    }
    let Some(&second) = bytes.get(1) else { return last.then_some((character(27, false), 1)) };
    if !matches!(second, b'[' | b'O') || last && bytes.len() == 2 {
        // Two Escapes are two keys.
        return Some(if second == 27 {
            (character(27, false), 1)
        } else {
            (character(second.into(), true), 2)
        });
    }
    let mut n = 2;
    let pointer = bytes.get(n) == Some(&b'<');
    n += usize::from(pointer);
    let (mut numbers, mut which) = ([0u32; 3], 0);
    let end = loop {
        let Some(&b) = bytes.get(n) else {
            return last.then_some((Event::Nothing, bytes.len()));
        };
        n += 1;
        match b {
            b'0'..=b'9' => {
                if let Some(v) = numbers.get_mut(which) {
                    *v = v.saturating_mul(10).saturating_add((b - b'0').into()).min(0xffff);
                }
            }
            b';' => which += 1,
            0x40..=0x7e => break b,
            _ => {}
        }
    };
    if pointer {
        let [buttons, x, y] = numbers;
        let (x, y) = (x as i32 - 1, y as i32 - 1);
        return Some((Event::Pointer { buttons: buttons as u8, x, y, pressed: end == b'M' }, n));
    }
    let Some((code, extended)) = special(end, numbers[0]) else {
        return Some((Event::Nothing, n));
    };
    let with = numbers[1].saturating_sub(1);
    let shift = with & 1 != 0 || end == b'Z';
    let (alt, control) = (with & 2 != 0, with & 4 != 0);
    let char = if code == 9 { 9 } else { 0 };
    Some((Event::Key { code, char, extended, shift, alt, control }, n))
}
