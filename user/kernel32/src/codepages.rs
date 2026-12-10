//! The code pages kernel32 converts through and the character classes
//! GetStringTypeW answers from (ARCHITECTURE "Code pages"). The tables
//! are `tools/nls_codepages.py`'s, measured on real Windows; this module
//! is the lookups over them: which page a number names, the character of
//! a byte and the byte of a character, and a unit's CT_CTYPE2/CT_CTYPE3
//! class.

use core::sync::atomic::{AtomicU32, Ordering};

use super::*;

pub(crate) mod tables;

pub(crate) use tables::{
    DEFAULT_CHAR, Page, UNICODE_DEFAULT, UTF8_MAX_CHAR, UTF8_NAME, UTF8_UNICODE_DEFAULT,
};

pub(crate) const CP_ACP: u32 = 0;
pub(crate) const CP_OEMCP: u32 = 1;
pub(crate) const CP_THREAD_ACP: u32 = 3;
pub(crate) const CP_UTF8: u32 = 65001;

/// The page a conversion argument names: CP_ACP (0) and CP_THREAD_ACP (3)
/// are the ANSI code page and CP_OEMCP (1) the OEM one, which is what
/// Windows resolves them to. Every other number is itself, CP_MACCP (2)
/// included: gala serves no Macintosh page, so leaving it unresolved is
/// what makes it refused and recorded rather than silently answered as
/// the ANSI page.
pub(crate) fn resolve(cp: u32) -> u32 {
    match cp {
        CP_ACP | CP_THREAD_ACP => super::text::GetACP(),
        CP_OEMCP => super::text::GetOEMCP(),
        _ => cp,
    }
}

/// The single-byte page `cp` is, if gala has its table. The table is
/// sorted by number, so this bisects.
pub(crate) fn page(cp: u32) -> Option<&'static Page> {
    let i = tables::PAGES.binary_search_by_key(&cp, |p| p.cp).ok()?;
    tables::PAGES.get(i)
}

/// The character byte `b` is in `p`. Every page here holds ASCII at its
/// own bytes (measured), so only the high half needs a table.
pub(crate) fn decode(p: &Page, b: u8) -> u16 {
    if b < 0x80 {
        b.into()
    } else {
        p.high.get(usize::from(b) - 0x80).copied().unwrap_or(UNICODE_DEFAULT)
    }
}

/// The byte of character `u` in `p`, if the page holds that character.
/// A character below 0x80 is its own byte: where a page's high half holds
/// one again (20127 maps 0x80-0xff to U+0000-U+007F) Windows answers the
/// low byte, which is what leaving them out of the reverse map gives.
pub(crate) fn encode(p: &Page, u: u16) -> Option<u8> {
    if u < 0x80 {
        return Some(u as u8);
    }
    let i = p.rev.binary_search_by_key(&u, |e| e.0).ok()?;
    p.rev.get(i).map(|e| e.1)
}

/// The class of `c` in a run table: the last run that starts at or below
/// it. The tables start at U+0000, so there is always one.
fn class<T: Copy + Default>(runs: &[(u16, T)], c: u16) -> T {
    let i = match runs.binary_search_by_key(&c, |e| e.0) {
        Ok(i) => i,
        Err(0) => return T::default(),
        Err(i) => i - 1,
    };
    runs.get(i).map(|e| e.1).unwrap_or_default()
}

/// CT_CTYPE2 of a UTF-16 unit: the Unicode bidirectional class as
/// Windows numbers it (C2_LEFTTORIGHT 1 ... C2_OTHERNEUTRAL 11, 0 for a
/// character its tables do not place). No locale changes it (measured
/// under five thread locales).
pub(crate) fn ctype2(c: u16) -> u16 {
    class(&tables::CTYPE2, c).into()
}

/// CT_CTYPE3 of a UTF-16 unit (C3_NONSPACING 1 ... C3_ALPHA 0x8000).
pub(crate) fn ctype3(c: u16) -> u16 {
    class(&tables::CTYPE3, c)
}

/// How many of each capped row carry their detail (below).
const NAMED: u32 = 16;

/// A ledger row whose detail says which code page or character it was
/// about. The ledger folds rows by name *and* detail, so a program
/// narrowing a whole alphabet the page does not hold would otherwise
/// spend the ledger's 160 entries on one row a character: the first
/// `NAMED` reports carry their detail and the rest fold into one row with
/// detail 0, which still counts them.
fn capped(what: &'static [u8], detail: u64, reported: &AtomicU32) {
    let n = reported.fetch_add(1, Ordering::Relaxed);
    super::note(what, if n < NAMED { detail } else { 0 });
}

static UNSERVED: AtomicU32 = AtomicU32::new(0);
static NO_BEST_FIT: AtomicU32 = AtomicU32::new(0);

/// A code page gala has no table for, in the ledger with its number as
/// the detail: a program that asked for a page the converters cannot
/// serve says which one, rather than only being refused.
pub(crate) fn unserved(cp: u32) {
    capped(b"kernel32.dll!code page not served", cp.into(), &UNSERVED);
}

/// A character the page does not hold, narrowed to its default character
/// instead. Windows would look in the page's best-fit table first (452
/// characters of 1252 have an entry there, measured): gala has no
/// best-fit tables, so this row is what says a narrowing lost more than
/// Windows' would have (ROADMAP OF).
pub(crate) fn no_best_fit(c: u16) {
    capped(b"kernel32.dll!WideCharToMultiByte(no best-fit table)", c.into(), &NO_BEST_FIT);
}

/// Counts the units a conversion makes and writes the ones that fit.
/// Windows writes what fits and answers 0 with ERROR_INSUFFICIENT_BUFFER
/// (measured, both directions), and a destination size of 0 is a size
/// query that writes nothing.
pub(crate) struct Sink<T> {
    at: usize,
    buf: *mut T,
    cap: usize,
    over: bool,
}

impl<T> Sink<T> {
    pub(crate) fn new(buf: *mut T, cap: i32) -> Self {
        Self { at: 0, buf, cap: cap.max(0) as usize, over: false }
    }

    pub(crate) fn put(&mut self, v: T) {
        if self.cap > 0 {
            if self.at < self.cap {
                // SAFETY: `at` is inside the caller's buffer of `cap`.
                unsafe { self.buf.add(self.at).write(v) };
            } else {
                self.over = true;
            }
        }
        self.at += 1;
    }

    /// The count, or 0 with ERROR_INSUFFICIENT_BUFFER when the buffer was
    /// too small (what fitted stays written).
    pub(crate) fn done(self) -> i32 {
        if self.over { fail_with(ERROR_INSUFFICIENT_BUFFER, 0) } else { self.at as i32 }
    }
}

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
