//! Older GDI calls Delphi's VCL makes (Inno Setup's Setup), each the
//! documented equivalent of a newer one gala has: GetTextExtentPointW
//! (GetTextExtentPoint32W: the documentation keeps the old one for
//! 16-bit compatibility), CreatePenIndirect (CreatePen from a LOGPEN),
//! UnrealizeObject (a brush's origin and a palette's realization are
//! nothing gala keeps: TRUE for those objects), RectVisible (the
//! rectangle meets the DC's clipping region), and LineDDA (the points of
//! a line, its last one excluded, to a callback).

use crate::region::{GetClipBox, Rect};
use crate::{CreatePen, GetObjectType, Handle, draw};

/// GetTextExtentPointW: GetTextExtentPoint32W's result (the documentation
/// says the two compute the same extent for the text; only the older one
/// had a 16-bit rounding quirk, which Windows no longer has).
#[unsafe(no_mangle)]
pub extern "system" fn GetTextExtentPointW(
    hdc: Handle,
    text: *const u16,
    n: i32,
    size: *mut [i32; 2],
) -> i32 {
    draw::GetTextExtentPoint32W(hdc, text, n, size)
}

/// CreatePenIndirect(LOGPEN*): CreatePen(lopnStyle, lopnWidth.x,
/// lopnColor); NULL for no LOGPEN.
#[unsafe(no_mangle)]
pub extern "system" fn CreatePenIndirect(pen: *const u32) -> Handle {
    if pen.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: the caller's LOGPEN: style, POINT width, colour (16 bytes).
    let (style, width, color) = unsafe { (*pen, *pen.add(1), *pen.add(3)) };
    CreatePen(style as i32, width as i32, color)
}

/// UnrealizeObject(h): TRUE for a brush or a palette (nothing to reset:
/// gala aligns brushes to the DC's brush origin when drawing and maps
/// palettes on each use), FALSE for anything else.
#[unsafe(no_mangle)]
pub extern "system" fn UnrealizeObject(h: Handle) -> i32 {
    // OBJ_BRUSH, OBJ_PAL.
    i32::from(matches!(GetObjectType(h), 2 | 5))
}

/// RectVisible(hdc, rect): whether any of the rectangle (logical
/// coordinates) is within the DC's clipping region's bounds.
#[unsafe(no_mangle)]
pub extern "system" fn RectVisible(hdc: Handle, rect: *const Rect) -> i32 {
    if rect.is_null() {
        return 0;
    }
    let mut clip: Rect = [0; 4];
    // 0: ERROR (no DC), 1: NULLREGION.
    if matches!(GetClipBox(hdc, &mut clip), 0 | 1) {
        return 0;
    }
    // SAFETY: the caller's RECT.
    let r = unsafe { *rect };
    let (l, t, rr, b) = (r[0].min(r[2]), r[1].min(r[3]), r[0].max(r[2]), r[1].max(r[3]));
    i32::from(l < clip[2] && rr > clip[0] && t < clip[3] && b > clip[1])
}

type LineDdaProc = extern "system" fn(i32, i32, isize);

/// LineDDA(x1, y1, x2, y2, proc, data): calls `proc` for each point of
/// the line from (x1, y1) to (x2, y2) except the last: one point per step
/// along the longer axis, the other coordinate rounded to the nearest
/// (halves away from the start). TRUE (FALSE without a procedure).
#[unsafe(no_mangle)]
pub extern "system" fn LineDDA(
    x1: i32,
    y1: i32,
    x2: i32,
    y2: i32,
    proc_: Option<LineDdaProc>,
    data: isize,
) -> i32 {
    let Some(proc_) = proc_ else { return 0 };
    for (x, y) in line_points(x1, y1, x2, y2) {
        proc_(x, y, data);
    }
    1
}

/// The points LineDDA reports, the last one excluded.
fn line_points(x1: i32, y1: i32, x2: i32, y2: i32) -> impl Iterator<Item = (i32, i32)> {
    let (dx, dy) = (i64::from(x2) - i64::from(x1), i64::from(y2) - i64::from(y1));
    let steps = dx.abs().max(dy.abs());
    (0..steps).map(move |i| {
        // The minor coordinate: start + delta * i / steps, rounded half
        // away from the start.
        let along = |d: i64| {
            let num = d * i * 2;
            let q = (num.abs() + steps) / (2 * steps);
            if num < 0 { -q } else { q }
        };
        ((i64::from(x1) + along(dx)) as i32, (i64::from(y1) + along(dy)) as i32)
    })
}

// ---- The older calls Office's DLLs delay-load ----
//
// Measured on Windows (`gdi32_test`, the older calls section). Office's
// `WWLIB.DLL` and `OART.DLL` delay-load every gdi32 import they have, so
// a name gala does not export at all is an 0xc06d007f the first time one
// of them reaches it (ROADMAP, the OF row).

/// GetTextCharacterExtra(hdc): the spacing the device context adds
/// between characters, 0 by default. 0x80000000 for a handle that is no
/// device context, the last error left alone (Windows answers that way).
#[unsafe(no_mangle)]
pub extern "system" fn GetTextCharacterExtra(hdc: Handle) -> i32 {
    crate::with_dc(hdc, |dc, _| dc.char_extra).unwrap_or(i32::MIN)
}

/// SetTextCharacterExtra(hdc, extra): the spacing to add between
/// characters from now on, answering what it was. Every text extent and
/// every string drawn takes it into account, one space per character,
/// the last one included.
#[unsafe(no_mangle)]
pub extern "system" fn SetTextCharacterExtra(hdc: Handle, extra: i32) -> i32 {
    crate::with_dc(hdc, |dc, _| {
        let was = dc.char_extra;
        dc.char_extra = extra;
        was
    })
    .unwrap_or(i32::MIN)
}

/// GetAspectRatioFilterEx(hdc, size): the aspect ratio fonts are being
/// filtered by, which is a filter nobody has set: TRUE with 0, 0, as
/// Windows answers for a device context with no filter.
#[unsafe(no_mangle)]
pub extern "system" fn GetAspectRatioFilterEx(hdc: Handle, size: *mut [i32; 2]) -> i32 {
    if size.is_null() {
        return 0;
    }
    crate::with_dc(hdc, |_, _| {
        // SAFETY: the caller's SIZE.
        unsafe { *size = [0, 0] };
        1
    })
    .unwrap_or(0)
}

/// GetBitmapDimensionEx(bitmap, size): the size a caller has recorded on
/// a bitmap with SetBitmapDimensionEx, which is nothing to do with the
/// bitmap's own width and height: 0, 0 until one is recorded. FALSE for
/// a handle that is no bitmap, the last error left alone.
#[unsafe(no_mangle)]
pub extern "system" fn GetBitmapDimensionEx(bitmap: Handle, size: *mut [i32; 2]) -> i32 {
    if size.is_null() {
        return 0;
    }
    let Some(d) = crate::with_bitmap(bitmap, |b| b.dimension) else { return 0 };
    // SAFETY: the caller's SIZE.
    unsafe { *size = [d.0, d.1] };
    1
}

/// SetBitmapDimensionEx(bitmap, w, h, old): record a size on a bitmap
/// (in 0.1 mm units, which nothing in gala reads), answering the one it
/// had where a caller wants it.
#[unsafe(no_mangle)]
pub extern "system" fn SetBitmapDimensionEx(
    bitmap: Handle,
    w: i32,
    h: i32,
    old: *mut [i32; 2],
) -> i32 {
    let Some(was) = crate::with_bitmap(bitmap, |b| {
        let was = b.dimension;
        b.dimension = (w, h);
        was
    }) else {
        return 0;
    };
    if !old.is_null() {
        // SAFETY: the caller's SIZE.
        unsafe { *old = [was.0, was.1] };
    }
    1
}

/// GetKerningPairsA/W(hdc, count, pairs): the pairs of characters the
/// selected font moves closer together. gala's fonts have none that GDI
/// would report -- the kerning a font's own tables hold is not what this
/// answers, and Windows answers 0 for the same font -- so this is 0
/// pairs and nothing written.
#[unsafe(no_mangle)]
pub extern "system" fn GetKerningPairsW(hdc: Handle, _count: u32, _pairs: *mut u8) -> u32 {
    crate::with_dc(hdc, |_, _| 0).unwrap_or(0)
}

/// GetKerningPairsA: the same, with the pairs' characters in the code
/// page -- of which there are none either.
#[unsafe(no_mangle)]
pub extern "system" fn GetKerningPairsA(hdc: Handle, _count: u32, _pairs: *mut u8) -> u32 {
    crate::with_dc(hdc, |_, _| 0).unwrap_or(0)
}

/// GetPath(hdc, points, types, n): the points of the path being recorded
/// on a device context. gala records none -- the path calls themselves
/// answer and say so (`absent`) -- and this is what Windows answers for a
/// device context with no path: -1 with ERROR_CAN_NOT_COMPLETE, which is
/// the same answer and the same error either way, so a program that
/// checks is told the truth.
#[unsafe(no_mangle)]
pub extern "system" fn GetPath(
    hdc: Handle,
    _points: *mut [i32; 2],
    _types: *mut u8,
    _n: i32,
) -> i32 {
    const ERROR_CAN_NOT_COMPLETE: u32 = 1003;
    crate::with_dc(hdc, |_, _| ()).unwrap_or(());
    crate::set_last_error(ERROR_CAN_NOT_COMPLETE);
    -1
}
