//! From keys that go down and up to what a terminal sends: a layout, Ctrl,
//! Alt and Shift, Caps Lock, and the repeat of a key that is held, which a
//! keyboard leaves to its host.

use super::report::Down;

const MS: u64 = 10_000;
/// A held key comes again after this (100 ns), and then this often.
const DELAY: u64 = 500 * MS;
const RATE: u64 = 33 * MS;
/// What follows a lone Escape waits so long: programs tell it from an
/// escape sequence by time.
const APART: u64 = 100 * MS;

/// Keys nobody has read yet.
const QUEUE: usize = 16;

// Modifiers as xterm counts them, then ours.
const SHIFT: u8 = 1;
const ALT: u8 = 2;
const CTRL: u8 = 4;
const CAPS: u8 = 8;
const ALT_GR: u8 = 16;

const CAPS_LOCK: u8 = 0x39;

/// What the keys with characters on them give, by usage from 4 (A) to
/// 0x38 (/); '\0' where that is none.
pub type Level = [char; 53];

/// A keyboard layout. Another one is another value of this type.
pub struct Layout {
    pub plain: Level,
    pub shifted: Level,
    /// With the right Alt key, where that is AltGr.
    pub alt_gr: Option<Level>,
    /// The key ISO keyboards have beside the left Shift.
    pub iso: [char; 2],
}

#[rustfmt::skip]
pub static US: Layout = Layout {
    plain: [
        'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm',
        'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
        '1', '2', '3', '4', '5', '6', '7', '8', '9', '0',
        '\0', '\0', '\0', '\0', ' ',
        '-', '=', '[', ']', '\\', '\\', ';', '\'', '`', ',', '.', '/',
    ],
    shifted: [
        'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M',
        'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z',
        '!', '@', '#', '$', '%', '^', '&', '*', '(', ')',
        '\0', '\0', '\0', '\0', ' ',
        '_', '+', '{', '}', '|', '|', ':', '"', '~', '<', '>', '?',
    ],
    alt_gr: None,
    iso: ['\\', '|'],
};

impl Layout {
    fn char(&self, usage: u8, modifiers: u8) -> Option<char> {
        let n = usize::from(usage.checked_sub(4)?);
        let shift = modifiers & SHIFT != 0;
        let c = if usage == 0x64 {
            self.iso[usize::from(shift)]
        } else if let (Some(level), true) = (&self.alt_gr, modifiers & ALT_GR != 0) {
            *level.get(n)?
        } else {
            // Caps Lock is for letters alone: Latin-1's, as Unicode's tables
            // are larger than all the rest here.
            let letter = matches!(self.plain.get(n)?, 'a'..='z' | 'à'..='ö' | 'ø'..='þ');
            let caps = modifiers & CAPS != 0 && letter;
            *(if shift != caps { &self.shifted } else { &self.plain }).get(n)?
        };
        (c != '\0').then_some(c)
    }
}

/// The bytes of one key, at most.
type Bytes = ([u8; 8], usize);

fn put(out: &mut Bytes, bytes: &[u8]) {
    for &b in bytes {
        if let Some(to) = out.0.get_mut(out.1) {
            *to = b;
            out.1 += 1;
        }
    }
}

/// What a terminal (xterm) sends for a key; nothing for one it has nothing
/// for.
fn encode(layout: &Layout, usage: u8, modifiers: u8) -> Bytes {
    let mut out = ([0; 8], 0);
    let xterm = modifiers & (SHIFT | ALT | CTRL);
    // ESC [ and a letter, or ESC [ a number ~; with modifiers as xterm's.
    let mut letter = |c: u8| {
        if xterm == 0 {
            put(&mut out, &[0x1b, b'[', c]);
        } else {
            put(&mut out, &[0x1b, b'[', b'1', b';', b'1' + xterm, c]);
        }
    };
    match usage {
        0x4f => letter(b'C'),
        0x50 => letter(b'D'),
        0x51 => letter(b'B'),
        0x52 => letter(b'A'),
        0x4a => letter(b'H'),
        0x4d => letter(b'F'),
        0x2b if modifiers & SHIFT != 0 => put(&mut out, b"\x1b[Z"),
        // F1 to F4 are the VT100's PF keys.
        0x3a..=0x3d if xterm == 0 => put(&mut out, &[0x1b, b'O', b'P' + usage - 0x3a]),
        0x3a..=0x3d => letter(b'P' + usage - 0x3a),
        0x3e..=0x45 | 0x49 | 0x4b | 0x4c | 0x4e => {
            let number = match usage {
                0x3e => 15,
                0x3f..=0x43 => usage - 0x3f + 17,
                0x44 | 0x45 => usage - 0x44 + 23,
                0x49 => 2,
                0x4b => 5,
                0x4c => 3,
                _ => 6,
            };
            put(&mut out, b"\x1b[");
            if number > 9 {
                put(&mut out, &[b'0' + number / 10]);
            }
            put(&mut out, &[b'0' + number % 10]);
            if xterm != 0 {
                put(&mut out, &[b';', b'1' + xterm]);
            }
            put(&mut out, b"~");
        }
        _ => {
            let ctrl = modifiers & CTRL != 0;
            let c = match usage {
                0x28 if ctrl => '\n',
                0x28 | 0x58 => '\r',
                0x29 => '\x1b',
                0x2a if ctrl => '\x08',
                0x2a => '\x7f',
                0x2b => '\t',
                // The keypad, always as if Num Lock were on.
                0x54..=0x57 => char::from(b"/*-+"[usize::from(usage - 0x54)]),
                0x59..=0x63 => char::from(b"1234567890."[usize::from(usage - 0x59)]),
                _ => match layout.char(usage, modifiers) {
                    None => return out,
                    Some(c) if ctrl => match control(c) {
                        None => return out,
                        Some(c) => c,
                    },
                    Some(c) => c,
                },
            };
            if modifiers & ALT != 0 {
                put(&mut out, b"\x1b");
            }
            put(&mut out, c.encode_utf8(&mut [0; 4]).as_bytes());
        }
    }
    out
}

/// The control character Ctrl makes of a key.
fn control(c: char) -> Option<char> {
    Some(match c {
        'a'..='z' | 'A'..='Z' | '[' | '\\' | ']' | '^' | '_' => char::from(c as u8 & 0x1f),
        ' ' | '@' | '2' => '\0',
        // As xterm: the ones that are hard to reach.
        '{' | '3' => '\x1b',
        '|' | '4' => '\x1c',
        '}' | '5' => '\x1d',
        '6' | '~' | '`' => '\x1e',
        '7' | '-' | '/' => '\x1f',
        '?' | '8' => '\x7f',
        _ => return None,
    })
}

pub struct Keyboard {
    layout: &'static Layout,
    down: Down,
    caps: bool,
    /// The key that is held, and when it comes again.
    held: Option<(u8, u64)>,
    queue: [(u8, u8); QUEUE],
    len: usize,
    /// What did not fit in the reader's buffer.
    rest: Bytes,
    /// Nothing is read before: a lone Escape was.
    quiet: u64,
    /// Keys there was no room for.
    pub lost: u16,
}

impl Keyboard {
    pub const fn new(layout: &'static Layout) -> Self {
        Keyboard {
            layout,
            down: Down { modifiers: 0, keys: [0; 6] },
            caps: false,
            held: None,
            queue: [(0, 0); QUEUE],
            len: 0,
            rest: ([0; 8], 0),
            quiet: 0,
            lost: 0,
        }
    }

    pub fn caps(&self) -> bool {
        self.caps
    }

    fn modifiers(&self) -> u8 {
        let m = self.down.modifiers;
        let right_alt = if self.layout.alt_gr.is_some() { ALT_GR } else { ALT };
        [(0x22, SHIFT), (0x04, ALT), (0x40, right_alt), (0x11, CTRL)]
            .iter()
            .filter(|(bits, _)| m & bits != 0)
            .fold(if self.caps { CAPS } else { 0 }, |all, (_, is)| all | is)
    }

    fn push(&mut self, usage: u8) {
        let key = (usage, self.modifiers());
        // The Windows or Command key's shortcuts are nobody's here.
        if self.down.modifiers & 0x88 != 0 || encode(self.layout, usage, key.1).1 == 0 {
            return;
        }
        match self.queue.get_mut(self.len) {
            Some(place) => {
                *place = key;
                self.len += 1;
            }
            None => self.lost = self.lost.saturating_add(1),
        }
    }

    /// The keys that are down now.
    pub fn set(&mut self, down: Down, now: u64) {
        let before = core::mem::replace(&mut self.down, down);
        if self.held.is_some_and(|(key, _)| !down.keys.contains(&key)) {
            self.held = None;
        }
        for key in down.keys.into_iter().filter(|&k| k != 0 && !before.keys.contains(&k)) {
            if key == CAPS_LOCK {
                self.caps = !self.caps;
            } else {
                self.held = Some((key, now + DELAY));
                self.push(key);
            }
        }
    }

    /// Repeats the key that is held. While the program does not keep up,
    /// it does not pile up.
    pub fn poll(&mut self, now: u64) {
        if let Some((key, at)) = self.held
            && at <= now
        {
            self.held = Some((key, now + RATE));
            if self.len == 0 {
                self.push(key);
            }
        }
    }

    /// When `poll` or `read` has something next.
    pub fn next(&self, now: u64) -> Option<u64> {
        let quiet = (self.len > 0 && self.quiet > now).then_some(self.quiet);
        self.held.map(|h| h.1).into_iter().chain(quiet).min()
    }

    /// What was typed, as much as fits: how many bytes.
    pub fn read(&mut self, now: u64, buf: &mut [u8]) -> usize {
        if now < self.quiet {
            return 0;
        }
        let mut n = 0;
        while n < buf.len() {
            if self.rest.1 == 0 {
                if self.len == 0 {
                    break;
                }
                let (usage, modifiers) = self.queue[0];
                let bytes = encode(self.layout, usage, modifiers);
                // A key is cut only where nothing else would come at all.
                if n > 0 && bytes.1 > buf.len() - n {
                    break;
                }
                self.queue.copy_within(1..self.len, 0);
                self.len -= 1;
                self.rest = bytes;
            }
            let lone = self.rest.0[..self.rest.1] == *b"\x1b";
            let part = self.rest.1.min(buf.len() - n);
            buf[n..n + part].copy_from_slice(&self.rest.0[..part]);
            self.rest.0.copy_within(part.., 0);
            self.rest.1 -= part;
            n += part;
            if lone {
                self.quiet = now + APART;
                break;
            }
        }
        n
    }
}
