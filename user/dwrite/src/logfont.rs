//! A font as GDI knows it (LOGFONTW, wingdi.h):
//! IDWriteGdiInterop::ConvertFontToLOGFONT and ConvertFontFaceToLOGFONT,
//! which a program calls when it holds a DirectWrite font and has to
//! name it to the GDI half of Windows -- to measure with a device
//! context, to put it in a font dialog, or to draw with gdi32 after
//! laying the text out with DirectWrite. Word asks on the way to its
//! first window.
//!
//! The LOGFONT is of a font and not of a size (measured on the pinned
//! Windows, `dwrite_test` step 14): the height, the width, the
//! escapement and the orientation are all zero, because a DirectWrite
//! font has no size of its own -- the em size belongs to the text
//! format, and a program that wants one fills the height in itself.
//! What the conversion fills in is the font: its weight, whether it is
//! italic, DEFAULT_CHARSET, OUT_OUTLINE_PRECIS, and the family's name as
//! the face name, which is the name GDI looks a font up by (so gala
//! writes Selawik where Windows writes Arial, each the name its own
//! collection answered with).
//!
//! A refused conversion clears the whole structure first, as Windows'
//! does: nothing of a font a program was not given can be read back out
//! of it.

use core::ffi::c_void;

use crate::{DWRITE_E_FILEFORMAT, E_INVALIDARG, E_POINTER, HResult, S_OK, answered, font, missing};

// The font a device context has selected is GDI's to answer for, so the
// GDI interop object asks gdi32 -- as DirectWrite does on Windows, where
// dwrite.dll imports these three.
#[cfg_attr(
    target_arch = "x86",
    link(name = "gdi32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "gdi32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetCurrentObject(hdc: *mut c_void, kind: u32) -> *mut c_void;
    fn GetObjectW(handle: *mut c_void, size: i32, out: *mut c_void) -> i32;
    fn GetTextFaceW(hdc: *mut c_void, count: i32, out: *mut u16) -> i32;
}

/// OBJ_FONT: the kind of object GetCurrentObject is asked for.
const OBJ_FONT: u32 = 6;

/// LF_FACESIZE: the characters a LOGFONT's face name has room for,
/// terminator included.
const FACE_SIZE: usize = 32;
/// DEFAULT_CHARSET.
const DEFAULT_CHARSET: u8 = 1;
/// OUT_OUTLINE_PRECIS: the font is an outline font, which is what GDI is
/// told to pick when it looks this LOGFONT up again.
const OUT_OUTLINE_PRECIS: u8 = 8;

/// LOGFONTW, the structure the caller hands us to fill in.
#[repr(C)]
pub struct LogFont {
    height: i32,
    width: i32,
    escapement: i32,
    orientation: i32,
    weight: i32,
    italic: u8,
    underline: u8,
    strike_out: u8,
    charset: u8,
    out_precision: u8,
    clip_precision: u8,
    quality: u8,
    pitch_and_family: u8,
    face_name: [u16; FACE_SIZE],
}

impl LogFont {
    const EMPTY: LogFont = LogFont {
        height: 0,
        width: 0,
        escapement: 0,
        orientation: 0,
        weight: 0,
        italic: 0,
        underline: 0,
        strike_out: 0,
        charset: 0,
        out_precision: 0,
        clip_precision: 0,
        quality: 0,
        pitch_and_family: 0,
        face_name: [0; FACE_SIZE],
    };
}

/// The structure is Windows', so its size is part of the ABI and not
/// ours to choose: a program allocates it and we write into it.
const _: () = assert!(core::mem::size_of::<LogFont>() == 92);

/// ConvertFontToLOGFONT(font, logFont, &isSystemFont) (4). Every font of
/// gala's is of the system collection, so the system flag is always set.
pub extern "system" fn interop_ConvertFontToLOGFONT(
    _this: *const c_void,
    font_obj: *const c_void,
    out: *mut LogFont,
    is_system: *mut i32,
) -> HResult {
    let r = if is_system.is_null() {
        E_POINTER
    } else {
        let r = convert(font_obj, font::index_of_font(font_obj), out);
        // SAFETY: the caller's output, not NULL.
        unsafe { *is_system = i32::from(r == S_OK) };
        r
    };
    answered(b"IDWriteGdiInterop::ConvertFontToLOGFONT", r);
    r
}

/// ConvertFontFaceToLOGFONT(font, logFont) (5): the same LOGFONT for a
/// face, which has no system flag -- a face is one either way.
pub extern "system" fn interop_ConvertFontFaceToLOGFONT(
    _this: *const c_void,
    face: *const c_void,
    out: *mut LogFont,
) -> HResult {
    let r = convert(face, font::font_of_face(face), out);
    answered(b"IDWriteGdiInterop::ConvertFontFaceToLOGFONT", r);
    r
}

/// CreateFontFaceFromHdc(hdc, &fontFace) (6): the face of the font a
/// device context has selected, which is how a program that lays its
/// text out through GDI hands DirectWrite the font GDI chose. Word's
/// start-up asks for one as soon as it lays its window's text out, and
/// asked fourteen times in a row before it threw an exception of its own
/// when the answer was "unsupported".
///
/// The font is read from the context and not from a LOGFONT of the
/// program's, because the two differ: a LOGFONT names the family a
/// program asked for, while the context carries the one GDI realized
/// (GetTextFace), which is the font the text is measured and drawn with.
/// The weight comes from the selected font itself.
///
/// A font the collection does not answer to has no face to hand over,
/// and Windows answers DWRITE_E_FILEFORMAT for it -- what a bitmap font
/// gets, the stock font of a fresh context being one (measured,
/// `dwrite_test` step 52, which also measured that both the context and
/// the output are E_INVALIDARG when NULL, not E_POINTER).
pub extern "system" fn interop_CreateFontFaceFromHdc(
    _this: *const c_void,
    hdc: *mut c_void,
    out: *mut *const c_void,
) -> HResult {
    let r = face_from_hdc(hdc, out);
    answered(b"IDWriteGdiInterop::CreateFontFaceFromHdc", r);
    r
}

fn face_from_hdc(hdc: *mut c_void, out: *mut *const c_void) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output, not NULL.
    unsafe { *out = core::ptr::null() };
    if hdc.is_null() {
        return E_INVALIDARG;
    }
    // The family the context draws with, as GDI realized it.
    let mut name = [0u16; FACE_SIZE];
    // SAFETY: the caller's device context and a buffer of ours.
    let copied = unsafe { GetTextFaceW(hdc, FACE_SIZE as i32, name.as_mut_ptr()) };
    if copied <= 0 {
        missing(b"dwrite.dll!CreateFontFaceFromHdc: the context named no font", 0);
        return E_INVALIDARG;
    }
    let realized = match name.iter().position(|&c| c == 0) {
        Some(end) => &name[..end],
        None => &name[..],
    };
    if !font::family_stands_in_for(realized) {
        // Recorded with the name in it, so the log says which font a
        // program wanted a face for and this collection has not got.
        let mut row = [0u8; 96];
        let mut n = 0;
        for &b in b"dwrite.dll!CreateFontFaceFromHdc(no face for ".iter() {
            row[n] = b;
            n += 1;
        }
        for &c in realized {
            if n + 1 >= row.len() {
                break;
            }
            row[n] = if (0x20..0x7f).contains(&c) { c as u8 } else { b'?' };
            n += 1;
        }
        row[n] = b')';
        n += 1;
        missing(&row[..n], 0);
        return DWRITE_E_FILEFORMAT;
    }
    // The weight of the font itself, which decides which face of the
    // family it is. A context whose font GetObject will not describe is
    // taken as regular rather than refused: the family is there, and a
    // weight is a choice among its faces.
    let mut weight = 400;
    // SAFETY: the caller's device context.
    let selected = unsafe { GetCurrentObject(hdc, OBJ_FONT) };
    if !selected.is_null() {
        let mut lf = LogFont::EMPTY;
        // SAFETY: a handle gdi32 just gave us, and our own structure,
        // whose size is LOGFONTW's.
        let described = unsafe {
            GetObjectW(selected, core::mem::size_of::<LogFont>() as i32, (&raw mut lf).cast())
        };
        if described > 0 && lf.weight > 0 {
            weight = lf.weight as u32;
        }
    }
    font::face_for_weight(weight, out)
}

/// Fills the caller's LOGFONT in for the font at `index`, or clears it
/// and refuses. `object` is what the caller named the font with, which
/// the ledger wants when it is a font of someone else's.
fn convert(object: *const c_void, index: Option<usize>, out: *mut LogFont) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    // Cleared first: a refusal leaves nothing of a font in a structure
    // the program will read (measured -- Windows clears it too).
    // SAFETY: the caller's structure.
    unsafe { core::ptr::write(out, LogFont::EMPTY) };
    let Some(i) = index else {
        if !object.is_null() {
            missing(b"dwrite.dll!ConvertFontToLOGFONT: a font of another collection", 0);
        }
        return E_INVALIDARG;
    };
    let (weight, italic, name) = font::as_logfont(i);
    let mut face_name = [0u16; FACE_SIZE];
    for (to, &c) in face_name.iter_mut().zip(name).take(FACE_SIZE - 1) {
        *to = c;
    }
    // SAFETY: the caller's structure, as above.
    unsafe {
        core::ptr::write(
            out,
            LogFont {
                weight: weight as i32,
                italic: u8::from(italic),
                charset: DEFAULT_CHARSET,
                out_precision: OUT_OUTLINE_PRECIS,
                face_name,
                ..LogFont::EMPTY
            },
        );
    }
    S_OK
}
