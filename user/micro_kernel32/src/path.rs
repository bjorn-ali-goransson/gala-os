//! Paths: Win32's as NT's, and the current directory (it is the one the
//! kernel starts a program in: nothing here changes it).

use crate::nt::{UnicodeString, answer, parameter_text, wide};
use crate::{ERROR_INVALID_PARAMETER, set_error};

/// MAX_PATH and the prefix.
const LONGEST: usize = 270;
const SEPARATOR: u16 = b'\\' as u16;
const COLON: u16 = b':' as u16;
const DOT: u16 = b'.' as u16;

/// A path being put together, `\??\` first.
pub struct Path {
    text: [u16; LONGEST],
    len: usize,
    fits: bool,
}

const PREFIX: usize = 4;
/// `\??\C:\`: what `..` does not go above.
const ROOT: usize = 7;

fn is_separator(c: u16) -> bool {
    c == SEPARATOR || c == u16::from(b'/')
}

impl Path {
    fn push(&mut self, c: u16) {
        match self.text.get_mut(self.len) {
            Some(slot) => {
                *slot = c;
                self.len += 1;
            }
            None => self.fits = false,
        }
    }

    /// Appends the parts of `path`, resolving `.` and `..`.
    fn join(&mut self, path: &[u16]) {
        for part in path.split(|&c| is_separator(c)) {
            match part {
                [] | [DOT] => {}
                [DOT, DOT] => {
                    let kept = &self.text[..self.len];
                    let up = kept.iter().rposition(|&c| c == SEPARATOR).unwrap_or(0);
                    self.len = up.max(ROOT).min(self.len);
                }
                _ => {
                    if self.len > ROOT {
                        self.push(SEPARATOR);
                    }
                    part.iter().for_each(|&c| self.push(c));
                }
            }
        }
    }

    /// The full NT path of a Win32 path. None: too long, or empty.
    pub fn new(path: &[u16]) -> Option<Self> {
        let mut p = Path { text: [0; LONGEST], len: 0, fits: true };
        for c in *b"\\??\\" {
            p.push(c.into());
        }
        // `\\?\` and `\??\`: as it is.
        if let [a, b, c, d, rest @ ..] = path
            && [*a, *c, *d] == [SEPARATOR, u16::from(b'?'), SEPARATOR]
            && [SEPARATOR, u16::from(b'?')].contains(b)
        {
            rest.iter().for_each(|&c| p.push(c));
            return (p.fits && !rest.is_empty()).then_some(p);
        }
        let here = parameter_text(0x38);
        let (drive, rest, relative) = match path {
            [] => return None,
            [d, COLON, rest @ ..] => (*d, rest, !rest.first().is_some_and(|&c| is_separator(c))),
            [c, ..] if is_separator(*c) => (*here.first()?, path, false),
            _ => (*here.first()?, path, true),
        };
        p.push(drive);
        p.push(COLON);
        p.push(SEPARATOR);
        if relative {
            p.join(here.get(3..).unwrap_or(&[]));
        }
        p.join(rest);
        p.fits.then_some(p)
    }

    /// For the system calls.
    pub fn nt(&self) -> UnicodeString {
        UnicodeString::new(&self.text[..self.len])
    }

    /// As Win32 writes it.
    pub fn win32(&self) -> &[u16] {
        self.text.get(PREFIX..self.len).unwrap_or(&[])
    }

    /// Its directory and its last part.
    pub fn split(&self) -> (UnicodeString, &[u16]) {
        let text = &self.text[..self.len];
        let at = text.iter().rposition(|&c| c == SEPARATOR).unwrap_or(0);
        (UnicodeString::new(&text[..(at + 1).min(self.len)]), text.get(at + 1..).unwrap_or(&[]))
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFullPathNameW(
    name: *const u16,
    room: u32,
    out: *mut u16,
    file: *mut *const u16,
) -> u32 {
    // SAFETY: the caller's string and buffer.
    unsafe {
        let Some(path) = Path::new(wide(name)) else {
            set_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let text = path.win32();
        let n = answer(text, out, room);
        if !file.is_null() && (n as usize) == text.len() {
            let last = text.iter().rposition(|&c| c == SEPARATOR).map_or(0, |i| i + 1);
            let some = last < text.len();
            file.write(if some { out.add(last) } else { core::ptr::null() });
        }
        n
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetCurrentDirectoryW(room: u32, out: *mut u16) -> u32 {
    let mut here = parameter_text(0x38);
    // The parameters keep it with a separator at its end; Windows' answer
    // has one for a root only.
    if here.len() > 3 {
        here = here.strip_suffix(&[SEPARATOR]).unwrap_or(here);
    }
    // SAFETY: the caller's buffer.
    unsafe { answer(here, out, room) }
}
