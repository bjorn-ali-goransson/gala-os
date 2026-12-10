//! A DC's saved states (SaveDC/RestoreDC), its DC brush and pen colours,
//! the ANSI font calls, character widths, font data and font enumeration
//! (Chromium's chrome.dll delay-imports these). Behaviour as documented
//! on learn.microsoft.com (SaveDC, RestoreDC, SetDCBrushColor,
//! SetDCPenColor, CreateFontIndirectA, GetTextFaceA, GetCharWidthW,
//! GetFontData, EnumFontFamiliesExW).

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::font::{self, LogFont, TextMetricW};
use super::{Dc, Handle, Object, slot_of, with_dc};

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn MultiByteToWideChar(cp: u32, flags: u32, s: *const u8, n: i32, w: *mut u16, m: i32) -> i32;
}

const CLR_INVALID: u32 = 0xffff_ffff;
const GDI_ERROR: u32 = 0xffff_ffff;

// ---- Saved states ----

/// Every DC's saved states, oldest first: (the DC's slot, its state).
struct Saved {
    lock: AtomicBool,
    states: UnsafeCell<Vec<(usize, Dc)>>,
}

// SAFETY: every access is under `lock`.
unsafe impl Sync for Saved {}

static SAVED: Saved = Saved { lock: AtomicBool::new(false), states: UnsafeCell::new(Vec::new()) };

/// Runs `f` on the saved states (taken after the object table's lock
/// when both are held).
fn saved<R>(f: impl FnOnce(&mut Vec<(usize, Dc)>) -> R) -> R {
    while SAVED.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: under the lock.
    let r = f(unsafe { &mut *SAVED.states.get() });
    SAVED.lock.store(false, Ordering::Release);
    r
}

/// Drops a deleted DC's saved states.
pub(crate) fn forget(slot: usize) {
    saved(|states| states.retain(|(s, _)| *s != slot));
}

/// SaveDC: pushes the DC's state; the new depth (1 for the first), 0 on
/// failure.
#[unsafe(no_mangle)]
pub extern "system" fn SaveDC(hdc: Handle) -> i32 {
    let Some(slot) = slot_of(hdc) else { return 0 };
    with_dc(hdc, |dc, _| {
        saved(|states| {
            if states.try_reserve(1).is_err() {
                return 0;
            }
            states.push((slot, *dc));
            states.iter().filter(|(s, _)| *s == slot).count() as i32
        })
    })
    .unwrap_or(0)
}

/// RestoreDC(hdc, n): back to the state SaveDC returned `n` for (or the
/// `-n`th most recent for a negative `n`), dropping it and those saved
/// after it. FALSE for a depth that was not saved.
#[unsafe(no_mangle)]
pub extern "system" fn RestoreDC(hdc: Handle, n: i32) -> i32 {
    let Some(slot) = slot_of(hdc) else { return 0 };
    with_dc(hdc, |dc, _| {
        saved(|states| {
            let mine: Vec<usize> = states
                .iter()
                .enumerate()
                .filter(|(_, (s, _))| *s == slot)
                .map(|(i, _)| i)
                .collect();
            let depth = mine.len() as i32;
            let level = if n < 0 { depth + n + 1 } else { n };
            if n == 0 || level < 1 || level > depth {
                return 0;
            }
            let at = mine[level as usize - 1];
            *dc = states[at].1;
            let mut index = 0;
            states.retain(|(s, _)| {
                let keep = *s != slot || index < at;
                index += 1;
                keep
            });
            1
        })
    })
    .unwrap_or(0)
}

// ---- DC brush and pen colours ----

/// SetDCBrushColor: the DC_BRUSH colour; the previous one (CLR_INVALID
/// for a handle that is not a DC).
#[unsafe(no_mangle)]
pub extern "system" fn SetDCBrushColor(hdc: Handle, color: u32) -> u32 {
    with_dc(hdc, |dc, _| core::mem::replace(&mut dc.dc_brush, color & 0x00ff_ffff))
        .unwrap_or(CLR_INVALID)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetDCBrushColor(hdc: Handle) -> u32 {
    with_dc(hdc, |dc, _| dc.dc_brush).unwrap_or(CLR_INVALID)
}

/// SetDCPenColor: the DC_PEN colour; the previous one.
#[unsafe(no_mangle)]
pub extern "system" fn SetDCPenColor(hdc: Handle, color: u32) -> u32 {
    with_dc(hdc, |dc, _| core::mem::replace(&mut dc.dc_pen, color & 0x00ff_ffff))
        .unwrap_or(CLR_INVALID)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetDCPenColor(hdc: Handle) -> u32 {
    with_dc(hdc, |dc, _| dc.dc_pen).unwrap_or(CLR_INVALID)
}

// ---- ANSI fonts ----

/// LOGFONTA: LOGFONTW with an ANSI face name.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LogFontA {
    head: [i32; 5],
    bytes: [u8; 8],
    face: [u8; 32],
}

fn to_wide(lf: &LogFontA) -> LogFont {
    let mut face = [0u16; 32];
    let len = lf.face.iter().position(|&c| c == 0).unwrap_or(31).min(31);
    if len > 0 {
        // SAFETY: `len` bytes in, at most 31 units out (CP_ACP).
        unsafe { MultiByteToWideChar(0, 0, lf.face.as_ptr(), len as i32, face.as_mut_ptr(), 31) };
    }
    let [height, width, escapement, orientation, weight] = lf.head;
    let b = lf.bytes;
    LogFont {
        height,
        width,
        escapement,
        orientation,
        weight,
        italic: b[0],
        underline: b[1],
        strike_out: b[2],
        char_set: b[3],
        out_precision: b[4],
        clip_precision: b[5],
        quality: b[6],
        pitch_and_family: b[7],
        face,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateFontIndirectA(lf: *const LogFontA) -> Handle {
    if lf.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: the caller's LOGFONTA.
    let w = to_wide(unsafe { &*lf });
    super::CreateFontIndirectW(&w)
}

/// CreateFontA: a LOGFONTA from its fields.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn CreateFontA(
    height: i32,
    width: i32,
    escapement: i32,
    orientation: i32,
    weight: i32,
    italic: u32,
    underline: u32,
    strike_out: u32,
    char_set: u32,
    out_precision: u32,
    clip_precision: u32,
    quality: u32,
    pitch_and_family: u32,
    face: *const u8,
) -> Handle {
    let mut lf = LogFontA {
        head: [height, width, escapement, orientation, weight],
        bytes: [
            italic as u8,
            underline as u8,
            strike_out as u8,
            char_set as u8,
            out_precision as u8,
            clip_precision as u8,
            quality as u8,
            pitch_and_family as u8,
        ],
        face: [0; 32],
    };
    if !face.is_null() {
        for i in 0..31 {
            // SAFETY: the caller's NUL-terminated name, up to 31 bytes.
            let c = unsafe { *face.add(i) };
            if c == 0 {
                break;
            }
            lf.face[i] = c;
        }
    }
    CreateFontIndirectA(&lf)
}

fn font_of(dc: &Dc, slots: &[Object]) -> LogFont {
    match slots[dc.font] {
        Object::Font(f) => f,
        _ => LogFont::default_gui(),
    }
}

/// GetTextFaceA: the name of the family the selected font realized with
/// (GetTextFaceW's name; every family's name is ASCII, which no ANSI code
/// page changes). It copies at most `n` bytes and always terminates what
/// it copied, and answers with the bytes it wrote **without** counting
/// the terminator -- where GetTextFaceW counts it. With no buffer it
/// answers the whole length with the terminator, as the wide call does,
/// and with no room (`n` <= 0) it writes nothing and answers 0. All
/// measured on Windows 11 24H2: "Arial" answers 5 into a buffer, 6 with
/// none, and 3 into a buffer of 4.
#[unsafe(no_mangle)]
pub extern "system" fn GetTextFaceA(hdc: Handle, n: i32, buf: *mut u8) -> i32 {
    with_dc(hdc, |dc, slots| {
        let f = font_of(dc, slots);
        let name = font::family_of(&f).name.as_bytes();
        let mut ansi = [0u8; 64];
        let k = name.len().min(63);
        ansi[..k].copy_from_slice(&name[..k]);
        if buf.is_null() {
            return k as i32 + 1;
        }
        if n <= 0 {
            return 0;
        }
        let k = k.min((n - 1) as usize);
        // SAFETY: the caller's buffer of `n` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(ansi.as_ptr(), buf, k);
            *buf.add(k) = 0;
        }
        k as i32
    })
    .unwrap_or(0)
}

// ---- Widths and font data ----

/// GetCharWidthW(hdc, first, last, widths): each character's advance in
/// logical units, `last - first + 1` of them; FALSE when `last < first`.
#[unsafe(no_mangle)]
pub extern "system" fn GetCharWidthW(hdc: Handle, first: u32, last: u32, out: *mut i32) -> i32 {
    if out.is_null() || last < first {
        return 0;
    }
    with_dc(hdc, |dc, slots| {
        let m = font::metrics(&font_of(dc, slots));
        for (i, code) in (first..=last).enumerate() {
            let w = char::from_u32(code).map_or(0, |c| m.advance(c));
            // SAFETY: the caller's array of `last - first + 1` widths.
            unsafe { out.add(i).write(w) };
        }
        1
    })
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetCharWidth32W(hdc: Handle, first: u32, last: u32, out: *mut i32) -> i32 {
    GetCharWidthW(hdc, first, last, out)
}

/// The bytes of table `tag` (as GetFontData names it: the tag's bytes in
/// memory order; 0 for the whole file) of a TrueType file.
fn table(file: &'static [u8], tag: u32) -> Option<&'static [u8]> {
    if tag == 0 {
        return Some(file);
    }
    let be16 = |at: usize| Some(u16::from_be_bytes([*file.get(at)?, *file.get(at + 1)?]));
    let be32 = |at: usize| {
        Some(u32::from_be_bytes([
            *file.get(at)?,
            *file.get(at + 1)?,
            *file.get(at + 2)?,
            *file.get(at + 3)?,
        ]))
    };
    let want = tag.to_le_bytes();
    for i in 0..usize::from(be16(4)?) {
        let record = 12 + 16 * i;
        if file.get(record..record + 4)? == want {
            let (offset, length) = (be32(record + 8)? as usize, be32(record + 12)? as usize);
            return file.get(offset..offset.checked_add(length)?);
        }
    }
    None
}

/// GetFontData(hdc, table, offset, buf, size): bytes of the selected
/// font's file from `offset` in `table` (0: the whole file); the count
/// copied, or the size from `offset` when `buf` is NULL or `size` 0.
/// GDI_ERROR for a missing table, an offset past it, or a font without a
/// file (gala's fixed-pitch bitmap font).
#[unsafe(no_mangle)]
pub extern "system" fn GetFontData(
    hdc: Handle,
    tag: u32,
    offset: u32,
    buf: *mut c_void,
    size: u32,
) -> u32 {
    with_dc(hdc, |dc, slots| {
        let Some(bytes) = font::file(&font_of(dc, slots)).and_then(|f| table(f, tag)) else {
            return GDI_ERROR;
        };
        let Some(rest) = bytes.get(offset as usize..) else { return GDI_ERROR };
        if buf.is_null() || size == 0 {
            return rest.len() as u32;
        }
        let n = rest.len().min(size as usize);
        // SAFETY: the caller's buffer of `size` bytes.
        unsafe { core::ptr::copy_nonoverlapping(rest.as_ptr(), buf.cast::<u8>(), n) };
        n as u32
    })
    .unwrap_or(GDI_ERROR)
}

// ---- Enumeration ----

/// ENUMLOGFONTEXW: the LOGFONTW, the full name, the style, the script.
#[repr(C)]
pub struct EnumLogFontExW {
    font: LogFont,
    full_name: [u16; 64],
    style: [u16; 32],
    script: [u16; 32],
}

/// NEWTEXTMETRICEXW: TEXTMETRICW, its TrueType fields, FONTSIGNATURE.
#[repr(C)]
pub struct NewTextMetricExW {
    metric: TextMetricW,
    flags: u32,
    size_em: u32,
    cell_height: u32,
    avg_width: u32,
    signature: [u32; 6],
}

type FontEnumProcW =
    extern "system" fn(*const EnumLogFontExW, *const NewTextMetricExW, u32, isize) -> i32;

const TRUETYPE_FONTTYPE: u32 = 4;
const RASTER_FONTTYPE: u32 = 1;
const NTM_REGULAR: u32 = 0x40;
const NTM_BOLD: u32 = 0x20;
const NTM_ITALIC: u32 = 0x01;

fn put_str(out: &mut [u16], parts: &[&str]) {
    let room = out.len().saturating_sub(1);
    for (slot, c) in out[..room].iter_mut().zip(parts.iter().flat_map(|p| p.encode_utf16())) {
        *slot = c;
    }
}

/// EnumFontsW(hdc, face, callback, param): the fonts of the typeface
/// `face` (each of its styles), or one font of every typeface for NULL;
/// as EnumFontFamiliesExW with DEFAULT_CHARSET (whose callback receives
/// an ENUMLOGFONTEXW and NEWTEXTMETRICEXW, which start with the LOGFONTW
/// and TEXTMETRICW FONTENUMPROCW takes). The last callback's value, or 1
/// when there was none.
#[unsafe(no_mangle)]
pub extern "system" fn EnumFontsW(
    hdc: Handle,
    face: *const u16,
    callback: Option<FontEnumProcW>,
    param: isize,
) -> i32 {
    let mut filter = LogFont {
        height: 0,
        width: 0,
        escapement: 0,
        orientation: 0,
        weight: 0,
        italic: 0,
        underline: 0,
        strike_out: 0,
        char_set: 1, // DEFAULT_CHARSET
        out_precision: 0,
        clip_precision: 0,
        quality: 0,
        pitch_and_family: 0,
        face: [0; 32],
    };
    if !face.is_null() {
        for (i, slot) in filter.face.iter_mut().take(31).enumerate() {
            // SAFETY: the caller's NUL-terminated face name.
            let c = unsafe { *face.add(i) };
            if c == 0 {
                break;
            }
            *slot = c;
        }
    }
    EnumFontFamiliesExW(hdc, &filter, callback, param, 0)
}

/// The style name a face enumerates with: the weight's own name where
/// the family has faces of several weights, else "Regular" -- the family
/// name carries the weight for the families that have one face, as
/// "Segoe UI Semibold" and "Arial Black" do.
fn weight_name(family: &font::Family, weight: i32) -> &'static str {
    if family.weights.len() < 2 {
        return "Regular";
    }
    match weight {
        ..=300 => "Light",
        301..=350 => "Semilight",
        351..=500 => "Regular",
        501..=600 => "Semibold",
        601..=800 => "Bold",
        _ => "Black",
    }
}

/// A row saying what a program enumerated and how many faces it was
/// given: the filter's face name ("*" for the empty name that asks for
/// every family), the character set it asked with, and the count. First
/// seen only, by a hash of the name and the character set over 64
/// buckets. Read it to see which families a program looked for before it
/// laid text out -- and a count of 0 is a family it wanted and gala has
/// not got.
///
/// The character set belongs in the row because without it the count
/// cannot be held against Windows at all: Windows answers a named
/// family's four faces for ANSI_CHARSET and all thirty-four of them for
/// DEFAULT_CHARSET (one per character set the face covers), and answers
/// a symbol family -- Symbol, Wingdings, Webdings, Marlett -- with
/// nothing for ANSI_CHARSET and one face for DEFAULT_CHARSET. A row
/// saying only "0 faces" is as consistent with gala missing a family as
/// with gala answering exactly as Windows does.
fn note_enum(name: &[u16], char_set: u8, faces: u32) {
    static SEEN: AtomicU64 = AtomicU64::new(0);
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &c in name {
        hash = (hash ^ u64::from(c)).wrapping_mul(0x100_0000_01b3);
    }
    // The character set is part of the key: the same family asked for
    // with two of them is two answers, and the second must not be lost
    // to the first's bucket.
    hash = (hash ^ u64::from(char_set)).wrapping_mul(0x100_0000_01b3);
    let mask = 1u64 << (hash % 64);
    if SEEN.fetch_or(mask, Ordering::Relaxed) & mask != 0 {
        return;
    }
    let mut what = [0u8; 80];
    let mut n = 0;
    {
        let mut put = |bytes: &[u8]| {
            for &b in bytes {
                if n < what.len() {
                    what[n] = b;
                    n += 1;
                }
            }
        };
        put(b"gdi32.dll!EnumFontFamiliesExW(");
        if name.is_empty() {
            put(b"*");
        }
        for &c in name.iter().take(32) {
            put(&[if (0x20..0x7f).contains(&c) { c as u8 } else { b'?' }]);
        }
        put(b" charset ");
        let digits = [char_set / 100 + b'0', char_set / 10 % 10 + b'0', char_set % 10 + b'0'];
        let from = if char_set >= 100 {
            0
        } else if char_set >= 10 {
            1
        } else {
            2
        };
        put(&digits[from..]);
        put(b")");
    }
    crate::reached(&what[..n], u64::from(faces));
}

/// A row for a character set gala's faces do not cover, which matches no
/// family: a program asking for one is a program that will find no font
/// at all, which is worth a row of its own. First seen per character set.
fn note_charset(char_set: u8) {
    static SEEN: [AtomicU64; 4] =
        [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let (word, mask) = ((char_set / 64) as usize, 1u64 << (char_set % 64));
    if SEEN[word].fetch_or(mask, Ordering::Relaxed) & mask != 0 {
        return;
    }
    let mut what = *b"gdi32.dll!EnumFontFamiliesExW(charset NNN)";
    let digits = [char_set / 100 + b'0', char_set / 10 % 10 + b'0', char_set % 10 + b'0'];
    what[38..41].copy_from_slice(&digits);
    crate::unsupported(&what, u64::from(char_set));
}

/// EnumFontFamiliesExW: the families matching the LOGFONTW's face name
/// and character set, from `font::FAMILIES` -- the same table the font
/// mapper realizes a LOGFONT through, so every face a program is given
/// is a face it can also find here. An empty name enumerates every
/// family once, with its lightest upright face, as Windows answers with
/// each family's Regular; a family's own name enumerates each of its
/// faces, its upright weights first and then its italics where it has
/// them (GDI promises no order). A name no family has matches nothing
/// (no callback).
///
/// The character set chooses which families answer, as Windows' does:
/// ANSI_CHARSET the Latin ones, SYMBOL_CHARSET the symbol ones (Symbol,
/// Wingdings, Webdings, Marlett), DEFAULT_CHARSET both. Any other
/// character set matches nothing, gala having no face that is one.
/// Which of them a program asked with is the whole meaning of the
/// answer: Word asks after Times New Roman, Arial and Symbol with
/// DEFAULT_CHARSET, and a Symbol that answered nothing there would be a
/// name Word is given no font for. The last callback's value, or 1 when
/// there was none.
#[unsafe(no_mangle)]
pub extern "system" fn EnumFontFamiliesExW(
    hdc: Handle,
    filter: *const LogFont,
    callback: Option<FontEnumProcW>,
    param: isize,
    _flags: u32,
) -> i32 {
    let (Some(callback), false) = (callback, filter.is_null()) else { return 0 };
    if with_dc(hdc, |_, _| ()).is_none() {
        return 0;
    }
    // SAFETY: the caller's LOGFONTW.
    let filter = unsafe { &*filter };
    if !matches!(filter.char_set, font::ANSI_CHARSET | font::DEFAULT_CHARSET | font::SYMBOL_CHARSET)
    {
        note_charset(filter.char_set);
        return 1;
    }
    let name = filter.name();
    let one = if name.is_empty() {
        None
    } else {
        match font::family_named(name) {
            Some(family) => Some(family),
            None => {
                note_enum(name, filter.char_set, 0);
                return 1;
            }
        }
    };
    let mut result = 1;
    let mut faces = 0;
    for family in font::FAMILIES {
        if one.is_some_and(|o| !core::ptr::eq(family, o)) {
            continue;
        }
        // The character set asked for, where it was not left open.
        if filter.char_set != font::DEFAULT_CHARSET && filter.char_set != family.charset {
            continue;
        }
        for italic in [false, true] {
            // Only a named family enumerates its styles; an empty name
            // asks for one face of each family.
            if italic && (one.is_none() || !family.italic) {
                continue;
            }
            for &weight in family.weights {
                if one.is_none() && weight != family.weights[0] {
                    continue;
                }
                let mut face = [0u16; 32];
                put_str(&mut face, &[family.name]);
                let mut lf = LogFont {
                    weight,
                    char_set: family.charset,
                    pitch_and_family: if family.fixed { 0x31 } else { 0x22 },
                    face,
                    ..*filter
                };
                lf.height = -12;
                lf.width = 0;
                lf.italic = u8::from(italic);
                lf.quality = 0;
                let mut e = EnumLogFontExW {
                    font: lf,
                    full_name: [0; 64],
                    style: [0; 32],
                    script: [0; 32],
                };
                let style = weight_name(family, weight);
                match (style == "Regular", italic) {
                    (true, false) => {
                        put_str(&mut e.style, &["Regular"]);
                        put_str(&mut e.full_name, &[family.name]);
                    }
                    (true, true) => {
                        put_str(&mut e.style, &["Italic"]);
                        put_str(&mut e.full_name, &[family.name, " Italic"]);
                    }
                    (false, false) => {
                        put_str(&mut e.style, &[style]);
                        put_str(&mut e.full_name, &[family.name, " ", style]);
                    }
                    (false, true) => {
                        put_str(&mut e.style, &[style, " Italic"]);
                        put_str(&mut e.full_name, &[family.name, " ", style, " Italic"]);
                    }
                }
                put_str(&mut e.script, &["Western"]);
                // head's unitsPerEm (at 18); a bitmap face has no em.
                let em = font::file(&lf)
                    .and_then(|file| table(file, u32::from_le_bytes(*b"head")))
                    .and_then(|h| Some(u32::from(u16::from_be_bytes([*h.get(18)?, *h.get(19)?]))))
                    .unwrap_or(if family.fixed { 0 } else { 2048 });
                let metric = font::text_metrics(&lf);
                let m = NewTextMetricExW {
                    avg_width: metric.ave_char_width as u32,
                    cell_height: metric.height as u32,
                    metric,
                    flags: (if weight >= 700 { NTM_BOLD } else { NTM_REGULAR })
                        | if italic { NTM_ITALIC } else { 0 },
                    size_em: em,
                    signature: if family.charset == font::SYMBOL_CHARSET {
                        font::SYMBOL_SIGNATURE
                    } else {
                        font::LATIN_SIGNATURE
                    },
                };
                // A fixed-pitch family's faces are Noto Sans Mono's
                // bitmaps, which is what their metrics say too
                // (FF_MODERN, no TMPF_TRUETYPE): a raster font, not a
                // TrueType one whose outlines GetFontData could hand out.
                let kind = if family.fixed { RASTER_FONTTYPE } else { TRUETYPE_FONTTYPE };
                faces += 1;
                result = callback(&e, &m, kind, param);
                if result == 0 {
                    note_enum(name, filter.char_set, faces);
                    return result;
                }
            }
        }
    }
    note_enum(name, filter.char_set, faces);
    result
}
