//! The system's font fallback (IDWriteFactory2::GetSystemFontFallback):
//! which font has a piece of text. What it answers is measured on Windows
//! (`dwrite_test` step 72): a character is in the base font if that has a
//! glyph for it, else in the first of the system's fonts that has; the
//! answer covers the text up to where the font changes, joiners and
//! combining marks staying with the character before them. Text that no
//! font has comes back as that much text and no font.

use crate::{E_INVALIDARG, HResult, Iid, S_OK, VTable, answered, font, guid, query, reached, vt};
use core::ffi::c_void;

const IID_FALLBACK: Iid =
    guid(0xefa0_08f9, 0xf7a1, 0x48bf, [0xb0, 0x5c, 0xf2, 0x24, 0x71, 0x3c, 0xc0, 0xff]);

/// DWRITE_E_NOCOLOR.
const DWRITE_E_NOCOLOR: HResult = 0x8898_500c_u32 as i32;

#[repr(C)]
struct Fallback {
    vtbl: *const (),
}
// SAFETY: an immutable pointer to a static vtable.
unsafe impl Sync for Fallback {}

/// The one object (Windows makes one per call; nothing tells them apart).
static FALLBACK: Fallback = Fallback { vtbl: vt(&FALLBACK_VTBL) };

static FALLBACK_VTBL: VTable<4> = VTable([
    fallback_qi as *const (),
    crate::static_add_ref as *const (),
    crate::static_release as *const (),
    map_characters as *const (),
]);

extern "system" fn fallback_qi(
    this: *const c_void,
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    query(this, b"dwrite.dll!IDWriteFontFallback::QueryInterface", &[IID_FALLBACK], riid, out)
}

/// IDWriteFactory2::GetSystemFontFallback(&fallback).
pub extern "system" fn factory2_GetSystemFontFallback(
    _this: *const c_void,
    out: *mut *const c_void,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output.
    unsafe { *out = (&raw const FALLBACK).cast() };
    answered(b"IDWriteFactory2::GetSystemFontFallback", S_OK);
    S_OK
}

/// IDWriteFactory1::GetEudcFontCollection(&collection, checkForUpdates):
/// nobody has made characters of their own, so it is empty (measured).
pub extern "system" fn factory1_GetEudcFontCollection(
    _this: *const c_void,
    out: *mut *const c_void,
    _check: i32,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output.
    unsafe { *out = font::no_fonts() };
    S_OK
}

/// IDWriteFactory2::TranslateColorGlyphRun(originX, originY, glyphRun,
/// description, measuringMode, transform, palette, &layers): no font of
/// gala's has coloured glyphs.
#[allow(clippy::too_many_arguments)]
pub extern "system" fn factory2_TranslateColorGlyphRun(
    _this: *const c_void,
    _x: f32,
    _y: f32,
    run: *const c_void,
    _description: *const c_void,
    _measuring: u32,
    _transform: *const c_void,
    _palette: u32,
    out: *mut *const c_void,
) -> HResult {
    if run.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output.
    unsafe { *out = core::ptr::null() };
    DWRITE_E_NOCOLOR
}

/// The characters of an analysis source from a position on, asked of it a
/// block at a time as it gives them.
struct Text {
    source: *const c_void,
    at: u32,
    left: u32,
    block: *const u16,
    in_block: u32,
}

impl Text {
    fn unit(&mut self) -> Option<u16> {
        if self.left == 0 {
            return None;
        }
        if self.in_block == 0 {
            type GetText =
                extern "system" fn(*const c_void, u32, *mut *const u16, *mut u32) -> HResult;
            // SAFETY: the caller's IDWriteTextAnalysisSource, whose
            // GetTextAtPosition is slot 3.
            let hr = unsafe {
                let get: GetText =
                    core::mem::transmute(*(*self.source.cast::<*const *const c_void>()).add(3));
                get(self.source, self.at, &mut self.block, &mut self.in_block)
            };
            if hr != S_OK || self.block.is_null() || self.in_block == 0 {
                self.left = 0;
                return None;
            }
        }
        // SAFETY: the block has `in_block` more units.
        let unit = unsafe { *self.block };
        // SAFETY: as above, at most one past its end.
        self.block = unsafe { self.block.add(1) };
        self.in_block -= 1;
        self.at += 1;
        self.left -= 1;
        Some(unit)
    }
}

/// Whether `c` goes with the character before it whatever font that is in:
/// the joiners and variation selectors, and the combining marks a font may
/// have no glyph of its own for.
fn follows(c: char) -> bool {
    matches!(c, '\u{200c}' | '\u{200d}' | '\u{fe00}'..='\u{fe0f}' | '\u{300}'..='\u{36f}')
}

/// IDWriteFontFallback::MapCharacters(source, position, length,
/// baseCollection, baseFamily, weight, style, stretch, &mappedLength,
/// &font, &scale). Every font of gala's is upright and of normal width, in
/// the system's collection whichever one is named; the scale is 1.
#[allow(clippy::too_many_arguments)]
extern "system" fn map_characters(
    _this: *const c_void,
    source: *const c_void,
    position: u32,
    length: u32,
    _collection: *const c_void,
    family: *const u16,
    weight: u32,
    _style: u32,
    _stretch: u32,
    mapped: *mut u32,
    out: *mut *const c_void,
    scale: *mut f32,
) -> HResult {
    reached!(b"IDWriteFontFallback::MapCharacters");
    if source.is_null() || mapped.is_null() || out.is_null() || scale.is_null() {
        return E_INVALIDARG;
    }
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated name, or none.
    let name = unsafe {
        while !family.is_null() && *family.add(n) != 0 {
            n += 1;
        }
        if n == 0 { &[] } else { core::slice::from_raw_parts(family, n) }
    };
    let base = font::font_named(name, weight);
    let mut text =
        Text { source, at: position, left: length, block: core::ptr::null(), in_block: 0 };
    // The text's font, once a character has said which, and its length.
    let (mut found, mut taken) = (None, 0);
    let mut kept = None;
    while let Some(first) = kept.take().or_else(|| text.unit()) {
        let mut units = 1;
        let c = match first {
            0xd800..0xdc00 => match text.unit() {
                Some(low @ 0xdc00..0xe000) => {
                    units = 2;
                    let c = 0x1_0000 + (u32::from(first - 0xd800) << 10) + u32::from(low - 0xdc00);
                    char::from_u32(c)
                }
                other => {
                    kept = other;
                    None
                }
            },
            u => char::from_u32(u32::from(u)),
        };
        let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
        if found.is_none() || !follows(c) {
            let font = font::font_with(base, c);
            if *found.get_or_insert(font) != font {
                break;
            }
        }
        taken += units;
    }
    let font = found.unwrap_or(Some(base));
    if font.is_none() {
        crate::missing(b"dwrite.dll!no font of the system has a character", u64::from(taken));
    }
    // SAFETY: the caller's outputs.
    unsafe {
        *mapped = taken;
        *out = font.map_or(core::ptr::null(), font::system_font);
        *scale = 1.0;
    }
    S_OK
}
