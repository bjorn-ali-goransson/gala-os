//! What IDWriteFontFace1 and IDWriteFontFace2 add to a face, and the
//! coloured glyphs of emoji fonts (OpenType's COLR version 0 and CPAL: a
//! glyph is a stack of other glyphs, each in a colour of the palette).
//!
//! Skia draws a coloured glyph (Chromium's emoji) from
//! IDWriteFactory2::TranslateColorGlyphRun's enumerator, each of its runs
//! by GetGlyphRunOutline, and asks IDWriteFontFace2 first whether the font
//! is a coloured one and for its palette. What each call answers is
//! measured on Windows over the same font files (`dwrite_test` step 73).

use crate::font::{data, design, face, index_of, metrics, own_face};
use crate::glyphs::GlyphRun;
use crate::{E_INVALIDARG, HResult, Iid, S_OK, VTable, guid, missing, query, reached};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};
use ttf_parser::GlyphId;

const DWRITE_E_NOCOLOR: HResult = 0x8898_500c_u32 as i32;
const E_NOT_SUFFICIENT_BUFFER: HResult = 0x8007_007a_u32 as i32;
/// HRESULT_FROM_WIN32(ERROR_INVALID_STATE).
const E_NOT_VALID_STATE: HResult = 0x8007_139f_u32 as i32;
const E_OUTOFMEMORY: HResult = 0x8007_000e_u32 as i32;

const IID_ENUMERATOR: Iid =
    guid(0xd31fbe17, 0xf157, 0x41a2, [0x8d, 0x24, 0xcb, 0x77, 0x9e, 0x05, 0x60, 0xe8]);

/// The palette index of a layer drawn in the text's own colour.
const FOREGROUND: u16 = 0xffff;

// ---- The font's tables ---------------------------------------------------

fn table(font: usize, tag: &[u8; 4]) -> Option<&'static [u8]> {
    ttf_parser::RawFace::parse(data(font)?, 0).ok()?.table(ttf_parser::Tag::from_bytes(tag))
}

fn u16_at(t: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(t.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(t: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(t.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}

/// A coloured font's COLR and CPAL tables.
struct Colors {
    colr: &'static [u8],
    cpal: &'static [u8],
}

impl Colors {
    /// Those of font `i`, if it has both.
    fn of(i: usize) -> Option<Colors> {
        let c = Colors { colr: table(i, b"COLR")?, cpal: table(i, b"CPAL")? };
        (c.palettes() > 0).then_some(c)
    }

    fn palettes(&self) -> u32 {
        u16_at(self.cpal, 4).unwrap_or(0).into()
    }

    fn entries(&self) -> u32 {
        u16_at(self.cpal, 2).unwrap_or(0).into()
    }

    /// An entry of a palette: red, green, blue and alpha, 0 to 1.
    fn color(&self, palette: u32, entry: u32) -> Option<[f32; 4]> {
        if palette >= self.palettes() || entry >= self.entries() {
            return None;
        }
        let first = usize::from(u16_at(self.cpal, 12 + 2 * palette as usize)?);
        let at = u32_at(self.cpal, 8)?.checked_add(4 * (first + entry as usize))?;
        let [b, g, r, a]: [u8; 4] = self.cpal.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some([r, g, b, a].map(|v| f32::from(v) / 255.0))
    }

    /// The layers of a glyph, lowest first: their glyphs and palette
    /// entries. None for a glyph that is not coloured.
    fn layers(&self, glyph: u16) -> Option<impl Iterator<Item = (u16, u16)> + '_> {
        let count = usize::from(u16_at(self.colr, 2)?);
        let bases = u32_at(self.colr, 4)?;
        let (mut low, mut high) = (0, count);
        let record = loop {
            if low >= high {
                return None;
            }
            let mid = low.midpoint(high);
            let at = bases.checked_add(6 * mid)?;
            match u16_at(self.colr, at)?.cmp(&glyph) {
                core::cmp::Ordering::Equal => break at,
                core::cmp::Ordering::Less => low = mid + 1,
                core::cmp::Ordering::Greater => high = mid,
            }
        };
        let first = usize::from(u16_at(self.colr, record + 2)?);
        let n = usize::from(u16_at(self.colr, record + 4)?);
        let layers = u32_at(self.colr, 8)?;
        Some((first..first + n).map_while(move |k| {
            let at = layers.checked_add(4 * k)?;
            Some((u16_at(self.colr, at)?, u16_at(self.colr, at + 2)?))
        }))
    }
}

/// A glyph of the font that draws nothing, for the place of a coloured
/// one in the run of what is not (glyph 0 if it has none: nobody's).
fn blank(f: &ttf_parser::Face<'_>) -> u16 {
    (1..f.number_of_glyphs()).find(|&g| f.glyph_bounding_box(GlyphId(g)).is_none()).unwrap_or(0)
}

// ---- IDWriteFontFace1 -----------------------------------------------------

/// DWRITE_FONT_METRICS1: DWRITE_FONT_METRICS, the box all glyphs fit in,
/// the sub- and superscripts' places and sizes, and whether the font says
/// its typographic metrics are the ones to use.
fn metrics1(i: usize) -> [u8; 48] {
    let mut m = [0u8; 48];
    m[..20].copy_from_slice(&metrics(i));
    let Some(f) = face(i) else { return m };
    let b = f.global_bounding_box();
    let mut fields = [0i16; 12];
    fields[..4].copy_from_slice(&[b.x_min, b.y_max, b.x_max, b.y_min]);
    if let Some(os2) = f.tables().os2 {
        let (sub, sup) = (os2.subscript_metrics(), os2.superscript_metrics());
        fields[4..].copy_from_slice(&[
            sub.x_offset,
            sub.y_offset.saturating_neg(),
            sub.x_size,
            sub.y_size,
            sup.x_offset,
            sup.y_offset,
            sup.x_size,
            sup.y_size,
        ]);
        m[44] = os2.use_typographic_metrics().into();
    }
    for (k, v) in fields.iter().enumerate() {
        m[20 + 2 * k..22 + 2 * k].copy_from_slice(&v.to_le_bytes());
    }
    m
}

pub extern "system" fn face1_GetMetrics(this: *const c_void, out: *mut [u8; 48]) {
    reached!(b"IDWriteFontFace1::GetMetrics");
    if !out.is_null() {
        // SAFETY: the caller's DWRITE_FONT_METRICS1.
        unsafe { *out = metrics1(index_of(this)) };
    }
}

/// GetGdiCompatibleMetrics: the design metrics (gala does not hint).
pub extern "system" fn face1_GetGdiCompatibleMetrics(
    this: *const c_void,
    _em: f32,
    _pixels_per_dip: f32,
    _transform: *const c_void,
    out: *mut [u8; 48],
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    face1_GetMetrics(this, out);
    S_OK
}

/// GetCaretMetrics(*{slopeRise, slopeRun, offset}): hhea's.
pub extern "system" fn face1_GetCaretMetrics(this: *const c_void, out: *mut [i16; 3]) {
    reached!(b"IDWriteFontFace1::GetCaretMetrics");
    let hhea = table(index_of(this), b"hhea").unwrap_or(&[]);
    let at = |k| u16_at(hhea, k).unwrap_or(0) as i16;
    if !out.is_null() {
        // SAFETY: the caller's DWRITE_CARET_METRICS.
        unsafe { *out = [at(18), at(20), at(22)] };
    }
}

/// The characters font `i` has glyphs for, as ranges in order. None: no
/// memory.
fn ranges(i: usize) -> Option<Vec<[u32; 2]>> {
    let mut out: Vec<[u32; 2]> = Vec::new();
    let Some(cmap) = face(i).and_then(|f| f.tables().cmap) else { return Some(out) };
    let mut full = false;
    for sub in cmap.subtables.into_iter().filter(|s| s.is_unicode()) {
        sub.codepoints(|c| {
            if sub.glyph_index(c).is_none_or(|g| g.0 == 0) {
                return;
            }
            if let Some(r) = out.last_mut().filter(|r| r[0] <= c && c <= r[1].saturating_add(1)) {
                r[1] = r[1].max(c);
            } else if out.try_reserve(1).is_ok() {
                out.push([c, c]);
            } else {
                full = true;
            }
        });
    }
    if full {
        return None;
    }
    // Several tables say the same of most characters.
    out.sort_unstable();
    let mut n = 0;
    for k in 0..out.len() {
        if n > 0 && out[k][0] <= out[n - 1][1].saturating_add(1) {
            out[n - 1][1] = out[n - 1][1].max(out[k][1]);
        } else {
            out[n] = out[k];
            n += 1;
        }
    }
    out.truncate(n);
    Some(out)
}

/// GetUnicodeRanges(maxRanges, *ranges, *count): with too little room,
/// what fits, how many there are and E_NOT_SUFFICIENT_BUFFER.
pub extern "system" fn face1_GetUnicodeRanges(
    this: *const c_void,
    max: u32,
    out: *mut [u32; 2],
    count: *mut u32,
) -> HResult {
    reached!(b"IDWriteFontFace1::GetUnicodeRanges");
    if count.is_null() || (out.is_null() && max != 0) {
        return E_INVALIDARG;
    }
    let Some(ranges) = ranges(index_of(this)) else { return E_OUTOFMEMORY };
    for (k, r) in ranges.iter().take(max as usize).enumerate() {
        // SAFETY: the caller's array of `max`.
        unsafe { *out.add(k) = *r };
    }
    // SAFETY: the caller's output.
    unsafe { *count = ranges.len() as u32 };
    if ranges.len() > max as usize { E_NOT_SUFFICIENT_BUFFER } else { S_OK }
}

pub extern "system" fn face1_IsMonospacedFont(this: *const c_void) -> i32 {
    reached!(b"IDWriteFontFace1::IsMonospacedFont");
    face(index_of(this)).is_some_and(|f| f.is_monospaced()).into()
}

/// A glyph's advance in design units (glyph 0's for one the font has not
/// got); sideways, the height of a line by the typographic metrics, no
/// font having vertical ones here.
fn advance(f: &ttf_parser::Face<'_>, glyph: u16, sideways: bool) -> i32 {
    if sideways {
        let (_, ascent, descent, _) = design(f);
        return f.tables().os2.map_or(ascent + descent, |t| {
            i32::from(t.typographic_ascender()) - i32::from(t.typographic_descender())
        });
    }
    let g = if glyph < f.number_of_glyphs() { glyph } else { 0 };
    f.glyph_hor_advance(GlyphId(g)).unwrap_or(0).into()
}

/// Writes `of` each of the caller's glyphs.
fn each(
    this: *const c_void,
    count: u32,
    glyphs: *const u16,
    out: *mut i32,
    of: impl Fn(&ttf_parser::Face<'_>, u16) -> i32,
) -> HResult {
    if (glyphs.is_null() || out.is_null()) && count != 0 {
        return E_INVALIDARG;
    }
    let Some(f) = face(index_of(this)) else { return crate::E_FAIL };
    for k in 0..count as usize {
        // SAFETY: the caller's arrays of `count` entries.
        unsafe { *out.add(k) = of(&f, *glyphs.add(k)) };
    }
    S_OK
}

pub extern "system" fn face1_GetDesignGlyphAdvances(
    this: *const c_void,
    count: u32,
    glyphs: *const u16,
    out: *mut i32,
    sideways: i32,
) -> HResult {
    reached!(b"IDWriteFontFace1::GetDesignGlyphAdvances");
    each(this, count, glyphs, out, |f, g| advance(f, g, sideways != 0))
}

/// GetGdiCompatibleGlyphAdvances: whole pixels, in design units.
#[allow(clippy::too_many_arguments)]
pub extern "system" fn face1_GetGdiCompatibleGlyphAdvances(
    this: *const c_void,
    em: f32,
    pixels_per_dip: f32,
    _transform: *const c_void,
    _natural: i32,
    sideways: i32,
    count: u32,
    glyphs: *const u16,
    out: *mut i32,
) -> HResult {
    reached!(b"IDWriteFontFace1::GetGdiCompatibleGlyphAdvances");
    let pixels = em * pixels_per_dip;
    if pixels.is_nan() || pixels <= 0.0 {
        return E_INVALIDARG;
    }
    each(this, count, glyphs, out, |f, g| {
        let unit = pixels / f32::from(f.units_per_em().max(1));
        let whole = (advance(f, g, sideways != 0) as f32 * unit + 0.5) as i32;
        (whole as f32 / unit + 0.5) as i32
    })
}

/// A pair's adjustment by the `kern` table.
fn kerning(f: &ttf_parser::Face<'_>, left: u16, right: u16) -> i32 {
    let Some(kern) = f.tables().kern else { return 0 };
    let pairs = kern.subtables.into_iter().filter(|t| t.horizontal && !t.variable);
    pairs.filter_map(|t| t.glyphs_kerning(GlyphId(left), GlyphId(right))).map(i32::from).sum()
}

/// GetKerningPairAdjustments(count, *glyphs, *adjustments): of each glyph
/// with the one after it.
pub extern "system" fn face1_GetKerningPairAdjustments(
    this: *const c_void,
    count: u32,
    glyphs: *const u16,
    out: *mut i32,
) -> HResult {
    reached!(b"IDWriteFontFace1::GetKerningPairAdjustments");
    if (glyphs.is_null() || out.is_null()) && count != 0 {
        return E_INVALIDARG;
    }
    let Some(f) = face(index_of(this)) else { return crate::E_FAIL };
    for k in 0..count as usize {
        // SAFETY: the caller's arrays of `count` entries.
        unsafe {
            *out.add(k) = if k + 1 < count as usize {
                kerning(&f, *glyphs.add(k), *glyphs.add(k + 1))
            } else {
                0
            };
        }
    }
    S_OK
}

pub extern "system" fn face1_HasKerningPairs(this: *const c_void) -> i32 {
    reached!(b"IDWriteFontFace1::HasKerningPairs");
    let f = face(index_of(this));
    f.and_then(|f| f.tables().kern).is_some_and(|k| !k.subtables.is_empty()).into()
}

/// The em, in pixels, from which glyphs are better drawn as outlines:
/// anti-aliased, and aliased.
const OUTLINE_FROM: [f32; 2] = [100.0, 350.0];

/// The rendering mode for an em of so many pixels:
/// DWRITE_RENDERING_MODE_OUTLINE, or _NATURAL_SYMMETRIC (anti-aliased, as
/// gala draws).
fn mode_for(em: f32, dpi_y: f32, threshold: u32) -> u32 {
    let from = OUTLINE_FROM[usize::from(threshold != 0)];
    if em * dpi_y / 96.0 >= from { 6 } else { 5 }
}

#[allow(clippy::too_many_arguments)]
pub extern "system" fn face1_GetRecommendedRenderingMode(
    _this: *const c_void,
    em: f32,
    _dpi_x: f32,
    dpi_y: f32,
    _transform: *const c_void,
    _sideways: i32,
    threshold: u32,
    _measuring: u32,
    mode: *mut u32,
) -> HResult {
    reached!(b"IDWriteFontFace1::GetRecommendedRenderingMode");
    if mode.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output.
    unsafe { *mode = mode_for(em, dpi_y, threshold) };
    S_OK
}

/// Whether the font has glyphs for vertical text of their own (GSUB's
/// `vert`).
fn has_vertical(i: usize) -> bool {
    let Some(gsub) = table(i, b"GSUB") else { return false };
    let Some(list) = u16_at(gsub, 6).map(usize::from) else { return false };
    let count = u16_at(gsub, list).unwrap_or(0);
    (0..usize::from(count))
        .any(|k| gsub.get(list + 2 + 6 * k..).is_some_and(|r| r.starts_with(b"vert")))
}

/// GetVerticalGlyphVariants(count, *nominal, *vertical): the same glyphs,
/// which is right for a font that has none.
pub extern "system" fn face1_GetVerticalGlyphVariants(
    this: *const c_void,
    count: u32,
    glyphs: *const u16,
    out: *mut u16,
) -> HResult {
    reached!(b"IDWriteFontFace1::GetVerticalGlyphVariants");
    if (glyphs.is_null() || out.is_null()) && count != 0 {
        return E_INVALIDARG;
    }
    if has_vertical(index_of(this)) {
        missing(b"dwrite.dll!GetVerticalGlyphVariants(the font has some)", count.into());
    }
    // SAFETY: the caller's arrays of `count` entries, which may be one.
    unsafe { core::ptr::copy(glyphs, out, count as usize) };
    S_OK
}

pub extern "system" fn face1_HasVerticalGlyphVariants(this: *const c_void) -> i32 {
    reached!(b"IDWriteFontFace1::HasVerticalGlyphVariants");
    has_vertical(index_of(this)).into()
}

// ---- IDWriteFontFace2 -----------------------------------------------------

pub extern "system" fn face2_IsColorFont(this: *const c_void) -> i32 {
    reached!(b"IDWriteFontFace2::IsColorFont");
    Colors::of(index_of(this)).is_some().into()
}

pub extern "system" fn face2_GetColorPaletteCount(this: *const c_void) -> u32 {
    Colors::of(index_of(this)).map_or(0, |c| c.palettes())
}

pub extern "system" fn face2_GetPaletteEntryCount(this: *const c_void) -> u32 {
    Colors::of(index_of(this)).map_or(0, |c| c.entries())
}

/// GetPaletteEntries(palette, first, count, *colors).
pub extern "system" fn face2_GetPaletteEntries(
    this: *const c_void,
    palette: u32,
    first: u32,
    count: u32,
    out: *mut [f32; 4],
) -> HResult {
    reached!(b"IDWriteFontFace2::GetPaletteEntries");
    let Some(c) = Colors::of(index_of(this)).filter(|c| palette < c.palettes()) else {
        return DWRITE_E_NOCOLOR;
    };
    let fits = first.checked_add(count).is_some_and(|end| end <= c.entries());
    if !fits || (out.is_null() && count != 0) {
        return E_INVALIDARG;
    }
    for k in 0..count {
        let Some(color) = c.color(palette, first + k) else { return E_INVALIDARG };
        // SAFETY: the caller's array of `count`.
        unsafe { *out.add(k as usize) = color };
    }
    S_OK
}

/// GetRecommendedRenderingMode(.., params, *mode, *gridFit): grid fitting
/// off (DWRITE_GRID_FIT_MODE_DISABLED), nothing here hinting.
#[allow(clippy::too_many_arguments)]
pub extern "system" fn face2_GetRecommendedRenderingMode(
    _this: *const c_void,
    em: f32,
    _dpi_x: f32,
    dpi_y: f32,
    _transform: *const c_void,
    _sideways: i32,
    threshold: u32,
    _measuring: u32,
    _params: *const c_void,
    mode: *mut u32,
    grid_fit: *mut u32,
) -> HResult {
    reached!(b"IDWriteFontFace2::GetRecommendedRenderingMode");
    if mode.is_null() || grid_fit.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's outputs.
    unsafe {
        *mode = mode_for(em, dpi_y, threshold);
        *grid_fit = 1;
    }
    S_OK
}

// ---- IDWriteColorGlyphRunEnumerator ---------------------------------------

/// DWRITE_COLOR_GLYPH_RUN.
#[repr(C)]
struct ColorRun {
    run: GlyphRun,
    description: *const c_void,
    origin: [f32; 2],
    color: [f32; 4],
    palette: u16,
}

/// A run in layers: the glyphs without colours first, all together, then
/// each coloured one's layers, lowest first, a run each.
#[repr(C)]
struct Enumerator {
    vtbl: *const (),
    refs: AtomicU32,
    /// The run the enumerator is on: 0 before the first (what
    /// GetCurrentRun gives there is the first), then one more each.
    at: usize,
    runs: Vec<ColorRun>,
    /// What the runs point into.
    _glyphs: Vec<u16>,
    _advances: Vec<f32>,
    _offsets: Vec<[f32; 2]>,
}

static ENUMERATOR_VTBL: VTable<5> = VTable([
    enumerator_qi as *const (),
    enumerator_add_ref as *const (),
    enumerator_release as *const (),
    enumerator_move_next as *const (),
    enumerator_current as *const (),
]);

extern "system" fn enumerator_qi(
    this: *const c_void,
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    const CALL: &[u8] = b"dwrite.dll!IDWriteColorGlyphRunEnumerator::QueryInterface";
    let r = query(this, CALL, &[IID_ENUMERATOR], riid, out);
    if r == S_OK {
        enumerator_add_ref(this);
    }
    r
}

extern "system" fn enumerator_add_ref(this: *const c_void) -> u32 {
    // SAFETY: one of our Enumerator objects.
    unsafe { (*this.cast::<Enumerator>()).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

extern "system" fn enumerator_release(this: *const c_void) -> u32 {
    // SAFETY: one of our Enumerator objects, made by Box::into_raw.
    unsafe {
        let left = (*this.cast::<Enumerator>()).refs.fetch_sub(1, Ordering::AcqRel) - 1;
        if left == 0 {
            drop(Box::from_raw(this.cast_mut().cast::<Enumerator>()));
        }
        left
    }
}

extern "system" fn enumerator_move_next(this: *mut c_void, has: *mut i32) -> HResult {
    if has.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: one of our Enumerator objects, one thread's at a time as
    // documented; the caller's output.
    unsafe {
        let e = &mut *this.cast::<Enumerator>();
        e.at = (e.at + 1).min(e.runs.len() + 1);
        *has = (e.at <= e.runs.len()).into();
    }
    S_OK
}

extern "system" fn enumerator_current(this: *const c_void, out: *mut *const ColorRun) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: one of our Enumerator objects; the caller's output.
    unsafe {
        let e = &*this.cast::<Enumerator>();
        match e.runs.get(e.at.saturating_sub(1)) {
            Some(run) => {
                *out = run;
                S_OK
            }
            None => {
                *out = core::ptr::null();
                E_NOT_VALID_STATE
            }
        }
    }
}

/// The caller's `count` of something, or none.
///
/// # Safety
/// `p` is null or an array of `count`.
unsafe fn array<'a, T>(p: *const T, count: u32) -> Option<&'a [T]> {
    // SAFETY: as the caller promises.
    (!p.is_null()).then(|| unsafe { core::slice::from_raw_parts(p, count as usize) })
}

/// IDWriteFactory2::TranslateColorGlyphRun(originX, originY, glyphRun,
/// description, measuringMode, transform, palette, &layers):
/// DWRITE_E_NOCOLOR if no glyph of the run is coloured.
#[allow(clippy::too_many_arguments)]
pub extern "system" fn factory2_TranslateColorGlyphRun(
    _this: *const c_void,
    x: f32,
    y: f32,
    run: *const GlyphRun,
    _description: *const c_void,
    _measuring: u32,
    _transform: *const c_void,
    palette: u32,
    out: *mut *const c_void,
) -> HResult {
    reached!(b"IDWriteFactory2::TranslateColorGlyphRun");
    if run.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output.
    unsafe { *out = core::ptr::null() };
    // SAFETY: the caller's DWRITE_GLYPH_RUN.
    let run = unsafe { &*run };
    // SAFETY: its arrays.
    let (glyphs, advances, offsets) = unsafe {
        (
            array(run.indices, run.count),
            array(run.advances, run.count),
            array(run.offsets, run.count),
        )
    };
    let Some(font) = own_face(run.face) else {
        missing(b"dwrite.dll!TranslateColorGlyphRun(not a gala face)", 0);
        return E_INVALIDARG;
    };
    let Some(glyphs) = glyphs else {
        return if run.count == 0 { DWRITE_E_NOCOLOR } else { E_INVALIDARG };
    };
    let Some(colors) = Colors::of(font).filter(|c| palette < c.palettes()) else {
        return DWRITE_E_NOCOLOR;
    };
    if !glyphs.iter().any(|&g| colors.layers(g).is_some()) {
        return DWRITE_E_NOCOLOR;
    }
    let Some(f) = face(font) else { return crate::E_FAIL };
    match layered(run, glyphs, advances, offsets, (&f, &colors, palette), (x, y)) {
        Some(e) => {
            // SAFETY: the caller's output.
            unsafe { *out = e };
            S_OK
        }
        None => E_OUTOFMEMORY,
    }
}

/// The enumerator of `run`, some of whose glyphs are coloured. None: no
/// memory.
fn layered(
    run: &GlyphRun,
    glyphs: &[u16],
    advances: Option<&[f32]>,
    offsets: Option<&[[f32; 2]]>,
    (f, colors, palette): (&ttf_parser::Face<'_>, &Colors, u32),
    (x, y): (f32, f32),
) -> Option<*const c_void> {
    let n = glyphs.len();
    let layers =
        glyphs.iter().filter_map(|&g| colors.layers(g)).map(Iterator::count).sum::<usize>();
    let plain = glyphs.iter().any(|&g| colors.layers(g).is_none());
    // The plain run's glyphs, then each layer's.
    let (mut own, mut wide, mut shift) = (Vec::new(), Vec::new(), Vec::new());
    let mut runs: Vec<ColorRun> = Vec::new();
    own.try_reserve_exact(n + layers).ok()?;
    wide.try_reserve_exact(n).ok()?;
    shift.try_reserve_exact(n).ok()?;
    runs.try_reserve_exact(layers + 1).ok()?;
    let scale = run.em / f32::from(f.units_per_em().max(1));
    match advances {
        Some(a) => wide.extend_from_slice(a),
        None => {
            wide.extend(glyphs.iter().map(|&g| advance(f, g, run.sideways != 0) as f32 * scale))
        }
    }
    shift.extend_from_slice(offsets.unwrap_or(&[]));
    let empty = blank(f);
    own.extend(glyphs.iter().map(|&g| if colors.layers(g).is_some() { empty } else { g }));
    for &g in glyphs {
        own.extend(colors.layers(g).into_iter().flatten().map(|(layer, _)| layer));
    }
    // The vectors are as long as they will be: nothing moves from here on.
    // Every run begins with the first glyph's advance, whichever glyph it is
    // a layer of (as Windows gives it: a run of one glyph has no use for it).
    let part = |first: usize, at: usize, count: u32| GlyphRun {
        face: run.face,
        em: run.em,
        count,
        indices: &raw const own[first],
        advances: wide.as_ptr(),
        offsets: if shift.is_empty() { core::ptr::null() } else { &raw const shift[at] },
        sideways: run.sideways,
        bidi: run.bidi,
    };
    if plain {
        runs.push(ColorRun {
            run: part(0, 0, n as u32),
            description: core::ptr::null(),
            origin: [x, y],
            color: [0.0; 4],
            palette: FOREGROUND,
        });
    }
    let (mut pen, mut next) = (x, n);
    for (i, &g) in glyphs.iter().enumerate() {
        for (_, entry) in colors.layers(g).into_iter().flatten() {
            runs.push(ColorRun {
                run: part(next, i, 1),
                description: core::ptr::null(),
                origin: [pen, y],
                // The foreground, or an entry the palette has not got.
                color: colors.color(palette, entry.into()).unwrap_or([0.0; 4]),
                palette: entry,
            });
            next += 1;
        }
        pen += if run.bidi & 1 == 1 { -wide[i] } else { wide[i] };
    }
    let e = Enumerator {
        vtbl: ENUMERATOR_VTBL.0.as_ptr().cast(),
        refs: AtomicU32::new(1),
        at: 0,
        runs,
        _glyphs: own,
        _advances: wide,
        _offsets: shift,
    };
    Some(Box::into_raw(Box::new(e)).cast_const().cast())
}
