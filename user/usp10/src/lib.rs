//! gala's usp10.dll (Uniscribe, usp10.h): the OpenType shaping API a
//! program lays text out with -- Word's wwlib.dll delay-loads fourteen
//! of its functions, and without the DLL the loader fails the delayed
//! import (0xc06d007e) and the program dies.
//!
//! Uniscribe turns characters into the glyphs a program draws, in four
//! steps: `ScriptItemizeOpenType` splits text into runs of one script
//! and direction, `ScriptShapeOpenType` turns a run's characters into
//! glyphs, `ScriptPlaceOpenType` gives those glyphs their advances, and
//! `ScriptTextOut` draws them. gala's does all four over GDI's own
//! glyph calls (`GetGlyphIndicesW`, `GetCharWidthI`,
//! `GetCharABCWidthsI` and `ExtTextOutW` with ETO_GLYPH_INDEX,
//! ARCHITECTURE "gdi32"), so the glyphs a run is shaped into are the
//! ones the device context's font would have drawn for the characters,
//! and a shaped line comes out the same width GDI measures for the text
//! -- which `usp10_test` asserts, against real Windows' answers.
//!
//! What gala's Uniscribe does not do, and records to the ledger when it
//! is asked (OBSERVABILITY "Missing-features ledger"):
//!
//! - **Shaping**: a glyph per character, with no substitutions,
//!   ligatures, reordering or mark positioning. The OpenType tables a
//!   face carries are not read, so the three tag queries answer with no
//!   tags (an answer a face without GSUB or GPOS gives on Windows too)
//!   and `ScriptSubstituteSingleGlyph` hands the glyph back unchanged
//!   (what Windows answers where the feature substitutes nothing).
//! - **Direction**: runs are split by each character's own direction,
//!   with the neutrals (spaces, punctuation, digits) joining the run
//!   they follow, rather than by the Unicode bidirectional algorithm.
//!   `ScriptLayout`, which turns the levels into a drawing order, is
//!   the real reversal.
//! - **Without a device context**: Windows' cache holds enough of the
//!   font to shape again with no DC; gala's holds what the font
//!   properties are answered from, and shaping without one is
//!   E_PENDING -- the documented "ask me again with a context", which
//!   is what a caller does with it.

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]
#![allow(clippy::too_many_arguments)]

extern crate alloc;
use gala_heap as _;

use core::ffi::c_void;

// The 32-bit build (SysWOW64) takes the memory routines, 64-bit
// division helpers and unwind personality from ntrt's x86 runtime
// (ARCHITECTURE "Plan: WOW64").
#[cfg(target_arch = "x86")]
use ntrt as _;

/// MSVC-target codegen references this marker symbol directly, so it
/// cannot come from an import.
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[cfg_attr(
    target_arch = "x86",
    link(name = "gdi32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "gdi32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetGlyphIndicesW(
        hdc: *mut c_void,
        text: *const u16,
        n: i32,
        out: *mut u16,
        flags: u32,
    ) -> u32;
    fn GetCharWidthI(
        hdc: *mut c_void,
        first: u32,
        count: u32,
        glyphs: *const u16,
        widths: *mut i32,
    ) -> i32;
    fn GetCharABCWidthsI(
        hdc: *mut c_void,
        first: u32,
        count: u32,
        glyphs: *const u16,
        abc: *mut [i32; 3],
    ) -> i32;
    fn ExtTextOutW(
        hdc: *mut c_void,
        x: i32,
        y: i32,
        options: u32,
        rect: *const [i32; 4],
        text: *const u16,
        n: u32,
        dx: *const i32,
    ) -> i32;
}

// The routines `alloc` and `core` reference, which gala's ntdll
// exports (the same ones dwrite takes).
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
    // MSVC-target unwind tables reference it (gala's ntdll provides it).
    fn __CxxFrameHandler3();
    // The stack probe for frames over a page (ntdll exports it).
    fn __chkstk();
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
}

type HResult = i32;
const S_OK: HResult = 0;
const S_FALSE: HResult = 1;
const E_INVALIDARG: HResult = 0x8007_0057_u32 as i32;
const E_OUTOFMEMORY: HResult = 0x8007_000e_u32 as i32;
const E_FAIL: HResult = 0x8000_4005_u32 as i32;
/// E_PENDING: the call needs a device context the caller did not give
/// (documented for the shaping calls: ask again with one).
const E_PENDING: HResult = 0x8000_000a_u32 as i32;

/// ETO_GLYPH_INDEX: the text handed to ExtTextOutW is glyph indices.
const ETO_GLYPH_INDEX: u32 = 0x10;

/// Records a gap (ledger kind 2, "unsupported"), with a detail.
fn missing(what: &[u8], detail: u64) {
    // SAFETY: a valid buffer; the service only reads it.
    unsafe { GalaRecordMissing(what.as_ptr(), what.len(), 2, detail) };
}

/// Records a call gala answered (ledger kind 14, "answered"): not a gap,
/// so a run's thousands of shaped runs are not ranked among the things
/// gala lacks, but a program that stops right after one shows how far it
/// got.
fn answered(what: &[u8], hr: HResult) {
    // SAFETY: a valid buffer; the service only reads it.
    unsafe { GalaRecordMissing(what.as_ptr(), what.len(), 14, hr as u32 as u64) };
}

// ---- the script table -------------------------------------------------

/// SCRIPT_PROPERTIES: langid, four flags, the character set, and the
/// rest of the flags in a second word.
#[repr(C)]
pub struct Properties {
    first: u32,
    second: u32,
}

// SAFETY: read-only data; the table hands out pointers into it and
// nothing ever writes through them.
unsafe impl Sync for Properties {}

/// Builds the first word: `langid` in the low 16 bits, then fNumeric,
/// fComplex, fNeedsWordBreaking and fNeedsCaretInfo, then bCharSet.
const fn properties(langid: u16, charset: u8, complex: bool, word_breaking: bool) -> Properties {
    let mut first = langid as u32;
    if complex {
        first |= 1 << 17;
    }
    if word_breaking {
        first |= 1 << 18;
    }
    first |= (charset as u32) << 20;
    Properties { first, second: 0 }
}

/// The scripts gala's itemizing tells apart. Every `eScript` it hands
/// back indexes the table `ScriptGetProperties` gives, which is what a
/// program uses the number for; Windows' own numbering is its business
/// and its table has hundreds of entries.
const SCRIPT_UNDEFINED: u16 = 0;
const SCRIPT_LATIN: u16 = 1;
const SCRIPT_HEBREW: u16 = 2;
const SCRIPT_ARABIC: u16 = 3;

static UNDEFINED: Properties = properties(0, 0, false, false);
static LATIN: Properties = properties(0x0409, 0, false, false);
/// HEBREW_CHARSET (177), read right to left.
static HEBREW: Properties = properties(0x040d, 177, true, true);
/// ARABIC_CHARSET (178).
static ARABIC: Properties = properties(0x0401, 178, true, true);

/// The table of pointers `ScriptGetProperties` hands out.
struct Table([*const Properties; 4]);

// SAFETY: pointers to read-only statics, never written through.
unsafe impl Sync for Table {}

static TABLE: Table = Table([&UNDEFINED, &LATIN, &HEBREW, &ARABIC]);

/// ScriptGetProperties(ppSp, piNumScripts): the script table and how
/// many entries it has. Either answer alone is enough (Windows takes a
/// NULL for the other and still succeeds, `usp10_test`).
#[unsafe(no_mangle)]
pub extern "system" fn ScriptGetProperties(
    table: *mut *const *const Properties,
    count: *mut i32,
) -> HResult {
    if !table.is_null() {
        // SAFETY: the caller's pointer to the table pointer.
        unsafe { *table = TABLE.0.as_ptr() };
    }
    if !count.is_null() {
        // SAFETY: the caller's count.
        unsafe { *count = TABLE.0.len() as i32 };
    }
    S_OK
}

// ---- itemizing --------------------------------------------------------

/// SCRIPT_ANALYSIS: eScript in the low ten bits, then fRTL, fLayoutRTL,
/// fLinkBefore, fLinkAfter, fLogicalOrder and fNoGlyphIndex, then the
/// SCRIPT_STATE word (uBidiLevel in its low five bits).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Analysis {
    bits: u16,
    state: u16,
}

/// SCRIPT_ITEM: where the run starts, and what it is.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Item {
    char_pos: i32,
    analysis: Analysis,
}

impl Analysis {
    /// Whether the run reads right to left (fRTL).
    fn rtl(self) -> bool {
        self.bits & (1 << 10) != 0
    }
}

/// What direction a character reads in, which is what a run is split on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    /// Spaces, punctuation and digits: they join the run they follow.
    Neutral,
    LeftToRight,
    Hebrew,
    Arabic,
}

/// A character's direction. The ranges are the Unicode blocks whose
/// letters are written right to left (Hebrew and Arabic, their
/// presentation forms included); everything else with a direction of its
/// own is left to right here.
fn direction(c: u16) -> Direction {
    match c {
        0x0590..=0x05ff | 0xfb1d..=0xfb4f => Direction::Hebrew,
        0x0600..=0x07bf | 0xfb50..=0xfdff | 0xfe70..=0xfeff => Direction::Arabic,
        // The characters with no direction of their own: spaces and the
        // controls below them, the ASCII punctuation and digits, and the
        // general punctuation block.
        0..=0x40 | 0x5b..=0x60 | 0x7b..=0xbf | 0x2000..=0x206f => Direction::Neutral,
        _ => Direction::LeftToRight,
    }
}

/// The script, OpenType tag and bidi level a direction makes a run of.
fn run_of(d: Direction) -> (u16, u32, u16) {
    match d {
        // 'latn', 'hebr' and 'arab' as OPENTYPE_TAGs: the four bytes in
        // memory order.
        Direction::Hebrew => (SCRIPT_HEBREW, 0x7262_6568, 1),
        Direction::Arabic => (SCRIPT_ARABIC, 0x6261_7261, 1),
        _ => (SCRIPT_LATIN, 0x6e74_616c, 0),
    }
}

/// ScriptItemizeOpenType(chars, cInChars, cMaxItems, control, state,
/// items, scriptTags, cItems): splits the text into runs of one script
/// and direction. The items are followed by a terminator whose iCharPos
/// is the length of the text, so the array needs one slot more than
/// there are runs -- Windows answers E_INVALIDARG when it has not got
/// it, and for no characters (`usp10_test`).
#[unsafe(no_mangle)]
pub extern "system" fn ScriptItemizeOpenType(
    chars: *const u16,
    c_in_chars: i32,
    c_max_items: i32,
    _control: *const c_void,
    _state: *const c_void,
    items: *mut Item,
    script_tags: *mut u32,
    c_items: *mut i32,
) -> HResult {
    if chars.is_null() || items.is_null() || c_items.is_null() {
        return E_INVALIDARG;
    }
    if c_in_chars <= 0 || c_max_items < 2 {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's text of `c_in_chars` characters.
    let text = unsafe { core::slice::from_raw_parts(chars, c_in_chars as usize) };
    let mut runs = 0usize;
    // The direction of the run that is open, which is the run's own and
    // not the last character's: a neutral joins the run it is in, and
    // the neutrals before the first letter belong to that letter's run
    // (an indented line is one run, not a run for its indent and a run
    // for its text).
    let first = text
        .iter()
        .map(|&c| direction(c))
        .find(|d| *d != Direction::Neutral)
        .unwrap_or(Direction::LeftToRight);
    let mut open: Option<Direction> = None;
    for (i, &c) in text.iter().enumerate() {
        let d = direction(c);
        let starts = match open {
            None => true,
            Some(_) if d == Direction::Neutral => false,
            Some(open) => d != open,
        };
        if starts {
            if runs + 1 >= c_max_items as usize {
                return E_INVALIDARG;
            }
            let direction = if i == 0 {
                first
            } else if d == Direction::Neutral {
                Direction::LeftToRight
            } else {
                d
            };
            open = Some(direction);
            let (script, tag, level) = run_of(direction);
            let rtl = level != 0;
            let item = Item {
                char_pos: i as i32,
                // fRTL and fLayoutRTL ride together: a run read right to
                // left is laid out that way.
                analysis: Analysis {
                    bits: script | if rtl { (1 << 10) | (1 << 11) } else { 0 },
                    state: level,
                },
            };
            // SAFETY: the caller's arrays; `runs` is below c_max_items.
            unsafe {
                items.add(runs).write(item);
                if !script_tags.is_null() {
                    script_tags.add(runs).write(tag);
                }
            }
            runs += 1;
        }
    }
    // The terminator: where the text ends, in no script. Windows tags it
    // with four spaces.
    // SAFETY: the caller's arrays; runs + 1 <= c_max_items.
    unsafe {
        items.add(runs).write(Item {
            char_pos: c_in_chars,
            analysis: Analysis { bits: SCRIPT_UNDEFINED, state: 0 },
        });
        if !script_tags.is_null() {
            script_tags.add(runs).write(0x2020_2020);
        }
        c_items.write(runs as i32);
    }
    S_OK
}

// ---- the cache --------------------------------------------------------

/// What gala's SCRIPT_CACHE holds: the glyph the device context's font
/// draws a space with, measured when the cache is made, which is what
/// `ScriptGetFontProperties` answers from without asking the context
/// again.
pub struct Cache {
    blank: u16,
}

/// The cache a SCRIPT_CACHE points at, making it from `hdc` when it is
/// cold. E_PENDING when there is no context to make it from (what
/// Windows answers for a cold cache and no DC).
fn cache_of(hdc: *mut c_void, cache: *mut *mut Cache) -> Result<*mut Cache, HResult> {
    if cache.is_null() {
        return Err(E_INVALIDARG);
    }
    // SAFETY: the caller's cache pointer.
    let held = unsafe { *cache };
    if !held.is_null() {
        return Ok(held);
    }
    if hdc.is_null() {
        return Err(E_PENDING);
    }
    let space = [0x20u16];
    let mut blank = 0u16;
    // SAFETY: a one-character text and a one-word buffer.
    unsafe { GetGlyphIndicesW(hdc, space.as_ptr(), 1, &mut blank, 0) };
    let layout = core::alloc::Layout::new::<Cache>();
    // SAFETY: a non-zero-sized layout.
    let made = unsafe { alloc::alloc::alloc(layout) }.cast::<Cache>();
    if made.is_null() {
        return Err(E_OUTOFMEMORY);
    }
    // SAFETY: fresh memory for one Cache, and the caller's pointer.
    unsafe {
        made.write(Cache { blank });
        *cache = made;
    }
    Ok(made)
}

/// ScriptFreeCache(psc): frees the cache and sets it to NULL. Freeing
/// one that is already NULL succeeds (Windows does), a NULL pointer to
/// it is E_INVALIDARG (`usp10_test`).
#[unsafe(no_mangle)]
pub extern "system" fn ScriptFreeCache(cache: *mut *mut Cache) -> HResult {
    if cache.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's cache pointer.
    let held = unsafe { *cache };
    if !held.is_null() {
        let layout = core::alloc::Layout::new::<Cache>();
        // SAFETY: the pointer came from `cache_of`'s allocation.
        unsafe {
            core::ptr::drop_in_place(held);
            alloc::alloc::dealloc(held.cast::<u8>(), layout);
            *cache = core::ptr::null_mut();
        }
    }
    S_OK
}

// ---- shaping, placing and drawing -------------------------------------

/// SCRIPT_GLYPHPROP: the visual attributes of a glyph, then a reserved
/// word.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GlyphProp {
    visual: u16,
    reserved: u16,
}

/// SCRIPT_CHARPROP: fCanGlyphAlone in the low bit.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CharProp {
    bits: u16,
}

/// GOFFSET: how far a glyph is shifted from the pen.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GOffset {
    du: i32,
    dv: i32,
}

/// ABC: the space before a run's ink, the ink, and the space after.
#[repr(C)]
pub struct Abc {
    a: i32,
    b: u32,
    c: i32,
}

/// SCRIPT_JUSTIFY_CHARACTER (2) with fClusterStart set: what a glyph of
/// its own, standing for one character, is (measured on Windows for
/// every glyph of a Latin run, spaces among them).
const CLUSTER_START: u16 = 2 | (1 << 4);

/// ScriptShapeOpenType(hdc, psc, psa, tagScript, tagLangSys, rcRangeChars,
/// rpRangeProperties, cRanges, chars, cChars, cMaxGlyphs, logClust,
/// charProps, outGlyphs, outGlyphProps, cGlyphs): the glyphs of a run.
///
/// gala shapes one glyph per character -- the glyph the context's font
/// has for it (GDI's GetGlyphIndicesW, the same answer ScriptGetCMap
/// gives) -- so a cluster is a character and `logClust[i]` is `i`. A run
/// that reads right to left is handed back in visual order, its glyphs
/// backwards and each character's cluster counted from the visual start,
/// as Windows does (`usp10_test`). Too little room for the glyphs is
/// E_OUTOFMEMORY, and a cold cache with no context E_PENDING.
#[unsafe(no_mangle)]
pub extern "system" fn ScriptShapeOpenType(
    hdc: *mut c_void,
    cache: *mut *mut Cache,
    analysis: *mut Analysis,
    _tag_script: u32,
    _tag_lang_sys: u32,
    _range_chars: *mut i32,
    _range_properties: *mut *mut c_void,
    _c_ranges: i32,
    chars: *const u16,
    c_chars: i32,
    c_max_glyphs: i32,
    log_clust: *mut u16,
    char_props: *mut CharProp,
    out_glyphs: *mut u16,
    out_glyph_props: *mut GlyphProp,
    c_glyphs: *mut i32,
) -> HResult {
    if chars.is_null()
        || analysis.is_null()
        || log_clust.is_null()
        || char_props.is_null()
        || out_glyphs.is_null()
        || out_glyph_props.is_null()
        || c_glyphs.is_null()
    {
        return E_INVALIDARG;
    }
    if c_chars <= 0 {
        return E_INVALIDARG;
    }
    let held = match cache_of(hdc, cache) {
        Ok(c) => c,
        Err(e) => {
            if e == E_PENDING {
                missing(b"usp10.dll!ScriptShapeOpenType(no device context)", 0);
            }
            return e;
        }
    };
    let _ = held;
    if c_max_glyphs < c_chars {
        return E_OUTOFMEMORY;
    }
    let n = c_chars as usize;
    // SAFETY: the caller's run and glyph buffer of at least `n`.
    let count = unsafe { GetGlyphIndicesW(hdc, chars, c_chars, out_glyphs, 0) };
    if count as i32 != c_chars {
        missing(b"usp10.dll!ScriptShapeOpenType: the context named no font", u64::from(count));
        return E_FAIL;
    }
    // SAFETY: the caller's analysis.
    let rtl = unsafe { (*analysis).rtl() };
    if rtl {
        // Visual order: the glyphs backwards.
        // SAFETY: the caller's glyph buffer of `n`.
        let glyphs = unsafe { core::slice::from_raw_parts_mut(out_glyphs, n) };
        glyphs.reverse();
    }
    for i in 0..n {
        // SAFETY: the caller's arrays of at least `n`.
        unsafe {
            log_clust.add(i).write(if rtl { (n - 1 - i) as u16 } else { i as u16 });
            char_props.add(i).write(CharProp { bits: 0 });
            out_glyph_props.add(i).write(GlyphProp { visual: CLUSTER_START, reserved: 0 });
        }
    }
    // SAFETY: the caller's count.
    unsafe { c_glyphs.write(c_chars) };
    answered(b"usp10.dll!ScriptShapeOpenType", S_OK);
    S_OK
}

/// ScriptPlaceOpenType(...): each glyph's advance, its offset from the
/// pen (zero, since nothing is shifted) and the run's ABC widths. The
/// advances add up to the three widths, and to the extent GDI measures
/// for the same text, which is what makes a shaped line the width the
/// program expects (`usp10_test`).
#[unsafe(no_mangle)]
pub extern "system" fn ScriptPlaceOpenType(
    hdc: *mut c_void,
    cache: *mut *mut Cache,
    _analysis: *mut Analysis,
    _tag_script: u32,
    _tag_lang_sys: u32,
    _range_chars: *mut i32,
    _range_properties: *mut *mut c_void,
    _c_ranges: i32,
    _chars: *const u16,
    _log_clust: *mut u16,
    _char_props: *mut CharProp,
    _c_chars: i32,
    glyphs: *const u16,
    _glyph_props: *const GlyphProp,
    c_glyphs: i32,
    advances: *mut i32,
    offsets: *mut GOffset,
    abc: *mut Abc,
) -> HResult {
    if glyphs.is_null() || c_glyphs <= 0 {
        return E_INVALIDARG;
    }
    if let Err(e) = cache_of(hdc, cache) {
        if e == E_PENDING {
            missing(b"usp10.dll!ScriptPlaceOpenType(no device context)", 0);
        }
        return e;
    }
    let n = c_glyphs as usize;
    let count = c_glyphs as u32;
    let mut total = 0i32;
    if !advances.is_null() {
        // SAFETY: the caller's array of `c_glyphs` advances.
        if unsafe { GetCharWidthI(hdc, 0, count, glyphs, advances) } == 0 {
            missing(b"usp10.dll!ScriptPlaceOpenType: no advances for the glyphs", 0);
            return E_FAIL;
        }
        for i in 0..n {
            // SAFETY: the caller's array of `n`.
            total += unsafe { *advances.add(i) };
        }
    }
    if !offsets.is_null() {
        for i in 0..n {
            // SAFETY: the caller's array of `n` offsets.
            unsafe { offsets.add(i).write(GOffset { du: 0, dv: 0 }) };
        }
    }
    if !abc.is_null() {
        // The run's ink starts where the first glyph's does and ends
        // where the last glyph's does; the rest is its middle, so the
        // three add up to the advances.
        let mut first = [0i32; 3];
        let mut last = [0i32; 3];
        // SAFETY: the caller's glyph array of `n`, and one ABC each.
        let got = unsafe {
            let a = GetCharABCWidthsI(hdc, 0, 1, glyphs, &mut first);
            let b = GetCharABCWidthsI(hdc, 0, 1, glyphs.add(n - 1), &mut last);
            a != 0 && b != 0
        };
        if !got {
            missing(b"usp10.dll!ScriptPlaceOpenType: no ABC widths for the glyphs", 0);
            return E_FAIL;
        }
        let (a, c) = (first[0], last[2]);
        // SAFETY: the caller's ABC.
        unsafe { abc.write(Abc { a, b: (total - a - c).max(0) as u32, c }) };
    }
    S_OK
}

/// ScriptTextOut(hdc, psc, x, y, fuOptions, lprc, psa, reserved,
/// iReserved, glyphs, cGlyphs, advances, justify, offsets): draws the
/// shaped run. The glyphs go to GDI as glyph indices
/// (ETO_GLYPH_INDEX) with the justified advances where the caller gave
/// them, so the line is drawn exactly where it was measured. A NULL
/// context is E_INVALIDARG (`usp10_test`).
#[unsafe(no_mangle)]
pub extern "system" fn ScriptTextOut(
    hdc: *mut c_void,
    cache: *mut *mut Cache,
    x: i32,
    y: i32,
    options: u32,
    rect: *const [i32; 4],
    _analysis: *const Analysis,
    _reserved: *const u16,
    _i_reserved: i32,
    glyphs: *const u16,
    c_glyphs: i32,
    advances: *const i32,
    justify: *const i32,
    _offsets: *const GOffset,
) -> HResult {
    if hdc.is_null() || glyphs.is_null() || c_glyphs <= 0 {
        return E_INVALIDARG;
    }
    if let Err(e) = cache_of(hdc, cache) {
        return e;
    }
    // Justified advances win where they are given, as documented.
    let dx = if justify.is_null() { advances } else { justify };
    // SAFETY: the caller's glyphs and advances, `c_glyphs` of each.
    let ok = unsafe {
        ExtTextOutW(hdc, x, y, options | ETO_GLYPH_INDEX, rect, glyphs, c_glyphs as u32, dx)
    };
    if ok == 0 {
        missing(b"usp10.dll!ScriptTextOut: the glyphs were not drawn", 0);
        return E_FAIL;
    }
    S_OK
}

// ---- what the font can say --------------------------------------------

/// SCRIPT_FONTPROPERTIES: the glyphs a face draws a space, a missing
/// character and an invalid one with, and how wide its kashida is.
#[repr(C)]
pub struct FontProperties {
    c_bytes: i32,
    wg_blank: u16,
    wg_default: u16,
    wg_invalid: u16,
    wg_kashida: u16,
    i_kashida_width: i32,
}

/// ScriptGetFontProperties(hdc, psc, sfp): the face's blank, default and
/// invalid glyphs. The blank is the glyph the face draws a space with
/// (which the cache holds) and the default is 0, its .notdef, as Windows
/// answers. gala justifies no Arabic, so there is no kashida: the glyph
/// is 0 and its width 0, which is what a face without one gives. The
/// caller must set cBytes (`usp10_test`).
#[unsafe(no_mangle)]
pub extern "system" fn ScriptGetFontProperties(
    hdc: *mut c_void,
    cache: *mut *mut Cache,
    out: *mut FontProperties,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's structure, whose first field says its size.
    if unsafe { (*out).c_bytes } != core::mem::size_of::<FontProperties>() as i32 {
        return E_INVALIDARG;
    }
    let held = match cache_of(hdc, cache) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // SAFETY: the cache this call made or found, and the caller's
    // structure.
    unsafe {
        out.write(FontProperties {
            c_bytes: core::mem::size_of::<FontProperties>() as i32,
            wg_blank: (*held).blank,
            wg_default: 0,
            wg_invalid: 0,
            wg_kashida: 0,
            i_kashida_width: 0,
        });
    }
    S_OK
}

/// ScriptGetCMap(hdc, psc, chars, cChars, dwFlags, outGlyphs): the
/// face's glyph for each character, S_FALSE where it has none (with 0,
/// its .notdef, for that character) -- Windows' answer, and GDI's own
/// GetGlyphIndicesW underneath. SGCM_RTL, which asks for the mirrored
/// form of a bracket, is recorded and ignored: gala mirrors nothing.
#[unsafe(no_mangle)]
pub extern "system" fn ScriptGetCMap(
    hdc: *mut c_void,
    cache: *mut *mut Cache,
    chars: *const u16,
    c_chars: i32,
    flags: u32,
    out_glyphs: *mut u16,
) -> HResult {
    if chars.is_null() || out_glyphs.is_null() || c_chars <= 0 {
        return E_INVALIDARG;
    }
    if let Err(e) = cache_of(hdc, cache) {
        return e;
    }
    if flags & 1 != 0 {
        missing(b"usp10.dll!ScriptGetCMap(SGCM_RTL: no mirrored forms)", u64::from(flags));
    }
    // SAFETY: the caller's text and buffer of `c_chars`.
    let count = unsafe { GetGlyphIndicesW(hdc, chars, c_chars, out_glyphs, 0) };
    if count as i32 != c_chars {
        missing(b"usp10.dll!ScriptGetCMap: the context named no font", u64::from(count));
        return E_FAIL;
    }
    // SAFETY: the buffer just filled.
    let glyphs = unsafe { core::slice::from_raw_parts(out_glyphs, c_chars as usize) };
    if glyphs.contains(&0) { S_FALSE } else { S_OK }
}

/// The three tag queries answer with no tags: gala reads no OpenType
/// tables, which is also what a face carrying none answers on Windows.
/// The gap is recorded once per call so a program that wanted a feature
/// is traceable to here.
fn no_tags(what: &'static [u8], c_max_tags: i32, tags: *mut u32, c_tags: *mut i32) -> HResult {
    if c_tags.is_null() || (c_max_tags > 0 && tags.is_null()) {
        return E_INVALIDARG;
    }
    missing(what, 0);
    // SAFETY: the caller's count.
    unsafe { c_tags.write(0) };
    S_OK
}

/// ScriptGetFontScriptTags(hdc, psc, psa, cMaxTags, scriptTags, cTags).
#[unsafe(no_mangle)]
pub extern "system" fn ScriptGetFontScriptTags(
    _hdc: *mut c_void,
    _cache: *mut *mut Cache,
    _analysis: *mut Analysis,
    c_max_tags: i32,
    tags: *mut u32,
    c_tags: *mut i32,
) -> HResult {
    no_tags(b"usp10.dll!ScriptGetFontScriptTags(no OpenType tables)", c_max_tags, tags, c_tags)
}

/// ScriptGetFontLanguageTags(hdc, psc, psa, tagScript, cMaxTags,
/// langSysTags, cTags).
#[unsafe(no_mangle)]
pub extern "system" fn ScriptGetFontLanguageTags(
    _hdc: *mut c_void,
    _cache: *mut *mut Cache,
    _analysis: *mut Analysis,
    _tag_script: u32,
    c_max_tags: i32,
    tags: *mut u32,
    c_tags: *mut i32,
) -> HResult {
    no_tags(b"usp10.dll!ScriptGetFontLanguageTags(no OpenType tables)", c_max_tags, tags, c_tags)
}

/// ScriptGetFontFeatureTags(hdc, psc, psa, tagScript, tagLangSys,
/// cMaxTags, featureTags, cTags).
#[unsafe(no_mangle)]
pub extern "system" fn ScriptGetFontFeatureTags(
    _hdc: *mut c_void,
    _cache: *mut *mut Cache,
    _analysis: *mut Analysis,
    _tag_script: u32,
    _tag_lang_sys: u32,
    c_max_tags: i32,
    tags: *mut u32,
    c_tags: *mut i32,
) -> HResult {
    no_tags(b"usp10.dll!ScriptGetFontFeatureTags(no OpenType tables)", c_max_tags, tags, c_tags)
}

/// ScriptSubstituteSingleGlyph(hdc, psc, psa, tagScript, tagLangSys,
/// tagFeature, lParameter, wGlyphId, pwOutGlyphId): the glyph a
/// one-for-one feature puts in another's place. gala substitutes
/// nothing, so the glyph comes back as it went in -- which is what
/// Windows answers where the feature has nothing to say about it, for a
/// real feature tag and for one no font ever had (`usp10_test`).
#[unsafe(no_mangle)]
pub extern "system" fn ScriptSubstituteSingleGlyph(
    _hdc: *mut c_void,
    _cache: *mut *mut Cache,
    _analysis: *mut Analysis,
    _tag_script: u32,
    _tag_lang_sys: u32,
    _tag_feature: u32,
    _parameter: i32,
    glyph: u16,
    out: *mut u16,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's glyph.
    unsafe { out.write(glyph) };
    S_OK
}

// ---- breaking and reordering ------------------------------------------

/// SCRIPT_LOGATTR: fSoftBreak, fWhiteSpace, fCharStop, fWordStop and
/// fInvalid, a byte per character.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LogAttr {
    bits: u8,
}

const SOFT_BREAK: u8 = 1;
const WHITE_SPACE: u8 = 1 << 1;
const CHAR_STOP: u8 = 1 << 2;
const WORD_STOP: u8 = 1 << 3;

/// Whether a character is the white space a word may break after: the
/// space, the tab, the line and paragraph separators, and the no-break
/// space's kin are not (a line may not break in them).
fn white_space(c: u16) -> bool {
    matches!(
        c,
        0x09 | 0x0a | 0x0b | 0x0c | 0x0d | 0x20 | 0x1680 | 0x2000..=0x200a | 0x205f | 0x3000
    )
}

/// ScriptBreak(chars, cChars, psa, la): where the carets and the line
/// breaks may go. Every character is a caret stop; white space is marked
/// as such; and the character after white space starts a word, so it is
/// a word stop and a place the line may break -- measured on Windows for
/// a Latin line (`usp10_test`). No characters is E_FAIL, which is the
/// answer Windows gives (and not the E_INVALIDARG of its neighbours).
#[unsafe(no_mangle)]
pub extern "system" fn ScriptBreak(
    chars: *const u16,
    c_chars: i32,
    _analysis: *const Analysis,
    attrs: *mut LogAttr,
) -> HResult {
    if chars.is_null() || attrs.is_null() {
        return E_INVALIDARG;
    }
    if c_chars <= 0 {
        return E_FAIL;
    }
    // SAFETY: the caller's text of `c_chars`.
    let text = unsafe { core::slice::from_raw_parts(chars, c_chars as usize) };
    let mut after_space = false;
    for (i, &c) in text.iter().enumerate() {
        let space = white_space(c);
        let mut bits = CHAR_STOP;
        if space {
            bits |= WHITE_SPACE;
        } else if after_space {
            bits |= SOFT_BREAK | WORD_STOP;
        }
        after_space = space;
        // SAFETY: the caller's array of `c_chars`.
        unsafe { attrs.add(i).write(LogAttr { bits }) };
    }
    S_OK
}

/// ScriptLayout(cRuns, pbLevel, piVisualToLogical, piLogicalToVisual):
/// the order the runs are drawn in, from their bidi levels. This is the
/// Unicode bidirectional algorithm's reordering (rule L2): from the
/// highest level down to the lowest odd one, every stretch of runs at
/// that level or above is reversed. Either map alone is enough; neither
/// is E_INVALIDARG, as is no runs (`usp10_test`).
#[unsafe(no_mangle)]
pub extern "system" fn ScriptLayout(
    c_runs: i32,
    levels: *const u8,
    visual_to_logical: *mut i32,
    logical_to_visual: *mut i32,
) -> HResult {
    if levels.is_null() || c_runs <= 0 {
        return E_INVALIDARG;
    }
    if visual_to_logical.is_null() && logical_to_visual.is_null() {
        return E_INVALIDARG;
    }
    let n = c_runs as usize;
    // SAFETY: the caller's levels, one per run.
    let levels = unsafe { core::slice::from_raw_parts(levels, n) };
    let mut order = alloc::vec::Vec::new();
    if order.try_reserve(n).is_err() {
        return E_OUTOFMEMORY;
    }
    for i in 0..n {
        order.push(i as i32);
    }
    let highest = levels.iter().copied().max().unwrap_or(0);
    let lowest_odd = levels.iter().copied().filter(|l| l % 2 == 1).min().unwrap_or(highest + 1);
    let mut level = highest;
    while level >= lowest_odd && level > 0 {
        let mut i = 0;
        while i < n {
            if levels[i] >= level {
                let start = i;
                while i < n && levels[i] >= level {
                    i += 1;
                }
                order[start..i].reverse();
            } else {
                i += 1;
            }
        }
        level -= 1;
    }
    for (visual, &logical) in order.iter().enumerate() {
        // SAFETY: the caller's maps, `n` long when given.
        unsafe {
            if !visual_to_logical.is_null() {
                visual_to_logical.add(visual).write(logical);
            }
            if !logical_to_visual.is_null() {
                logical_to_visual.add(logical as usize).write(visual as i32);
            }
        }
    }
    S_OK
}

/// The DLL entry point: nothing to set up.
#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup(_instance: usize, _reason: u32, _reserved: usize) -> i32 {
    1
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
