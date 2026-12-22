//! Drawing: PatBlt, Rectangle, pixels, lines, bitmaps (device-dependent
//! ones and DIB sections), BitBlt/StretchBlt with any ternary raster
//! operation, and text with the DC's font.

use crate::font::{self, LogFont};
use crate::surface::{Surface, mono};
use crate::{
    Bitmap, Dc, DcKind, Handle, Object, alloc, new_object, pixel, slot_of, unsupported, with,
    with_dc,
};

const SRCCOPY: u32 = 0x00cc_0020;
const ERROR_INVALID_HANDLE: u32 = 6;

/// The DC's brush colour (None: the null brush).
pub(crate) fn brush(dc: &Dc, slots: &[Object]) -> Option<u32> {
    match slots[dc.brush] {
        Object::Brush { color, null: false } => Some(color),
        _ => None,
    }
}

pub(crate) fn pen(dc: &Dc, slots: &[Object]) -> Option<(u32, i32)> {
    match slots[dc.pen] {
        Object::Pen { color, null: false, width, .. } => Some((color, width)),
        _ => None,
    }
}

/// Normalizes a rectangle given by a corner and a (possibly negative) size.
fn norm(x: i32, y: i32, w: i32, h: i32) -> (i32, i32, i32, i32) {
    let (x, w) = if w < 0 { (x + w, -w) } else { (x, w) };
    let (y, h) = if h < 0 { (y + h, -h) } else { (y, h) };
    (x, y, w, h)
}

/// A ternary raster operation's result for pattern `p`, source `s` and
/// destination `d` (bitwise): the operation's index (bits 16-23) is the
/// truth table over (P, S, D).
pub(crate) fn rop3(rop: u32, p: u32, s: u32, d: u32) -> u32 {
    let table = (rop >> 16) & 0xff;
    let mut out = 0;
    for i in 0..8 {
        if table >> i & 1 != 0 {
            let pp = if i & 4 != 0 { p } else { !p };
            let ss = if i & 2 != 0 { s } else { !s };
            let dd = if i & 1 != 0 { d } else { !d };
            out |= pp & ss & dd;
        }
    }
    out & 0x00ff_ffff
}

/// Whether the operation reads the source.
fn uses_source(rop: u32) -> bool {
    let t = (rop >> 16) & 0xff;
    ((t >> 2) & 0x33) != (t & 0x33)
}

/// Whether ternary raster operation `rop` reads the destination: its
/// result differs between destination bits 0 and 1.
fn uses_dest(rop: u32) -> bool {
    let t = (rop >> 16) & 0xff;
    (t >> 1) & 0x55 != t & 0x55
}

/// Whether ternary raster operation `rop` reads the pattern (the brush):
/// its result differs between pattern bits 0 and 1.
fn uses_pattern(rop: u32) -> bool {
    let t = (rop >> 16) & 0xff;
    (t >> 4) & 0x0f != t & 0x0f
}

#[unsafe(no_mangle)]
pub extern "system" fn PatBlt(hdc: Handle, x: i32, y: i32, w: i32, h: i32, rop: u32) -> i32 {
    if uses_source(rop) {
        return 0;
    }
    with_dc(hdc, |dc, slots| {
        // A null brush (NULL_BRUSH, BS_NULL) has no pattern to paint: an
        // operation that uses it changes nothing (FillRect with one is
        // how a control is drawn on its parent's background).
        let Some(p) = brush(dc, slots).or_else(|| (!uses_pattern(rop)).then_some(0)) else {
            return 1;
        };
        // Both corners mapped (the extents may scale).
        let (x0, y0) = dc.device_point(x, y);
        let (x1, y1) = dc.device_point(x.saturating_add(w), y.saturating_add(h));
        let (dx, dy, w, h) = norm(x0, y0, x1 - x0, y1 - y0);
        if !uses_dest(rop) {
            // One colour whatever is there (PATCOPY: FillRect; BLACKNESS,
            // WHITENESS): a fill, a row at a time.
            dc.fill(dx, dy, w, h, rop3(rop, p, 0, 0));
            return 1;
        }
        for yy in dy..dy + h {
            for xx in dx..dx + w {
                if dc.visible(xx, yy) {
                    let d = dc.surface.get(xx, yy).unwrap_or(0);
                    dc.surface.put(xx, yy, rop3(rop, p, 0, d));
                }
            }
        }
        1
    })
    .unwrap_or(0)
}

/// Rectangle(hdc, left, top, right, bottom): the brush inside, the pen's
/// outline (its width inward).
#[unsafe(no_mangle)]
pub extern "system" fn Rectangle(hdc: Handle, l: i32, t: i32, r: i32, b: i32) -> i32 {
    with_dc(hdc, |dc, slots| {
        let (x0, y0) = dc.device_point(l, t);
        let (x1, y1) = dc.device_point(r, b);
        if let Some(c) = brush(dc, slots) {
            dc.fill(x0, y0, x1 - x0, y1 - y0, c);
        }
        if let Some((c, w)) = pen(dc, slots) {
            dc.fill(x0, y0, x1 - x0, w, c);
            dc.fill(x0, y1 - w, x1 - x0, w, c);
            dc.fill(x0, y0, w, y1 - y0, c);
            dc.fill(x1 - w, y0, w, y1 - y0, c);
        }
        1
    })
    .unwrap_or(0)
}

const CLR_INVALID: u32 = 0xffff_ffff;

/// SetPixel: the colour set (a monochrome bitmap's black or white), or
/// CLR_INVALID outside the surface or clip.
#[unsafe(no_mangle)]
pub extern "system" fn SetPixel(hdc: Handle, x: i32, y: i32, color: u32) -> u32 {
    with_dc(hdc, |dc, _| {
        let (x, y) = dc.device_point(x, y);
        if !dc.visible(x, y) {
            return CLR_INVALID;
        }
        let c = pixel(color);
        dc.surface.put(x, y, c);
        pixel(if dc.surface.mono { mono(c) } else { c })
    })
    .unwrap_or(CLR_INVALID)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetPixel(hdc: Handle, x: i32, y: i32) -> u32 {
    with_dc(hdc, |dc, _| {
        let (x, y) = dc.device_point(x, y);
        if !dc.visible(x, y) {
            return CLR_INVALID;
        }
        dc.surface.get(x, y).map_or(CLR_INVALID, pixel)
    })
    .unwrap_or(CLR_INVALID)
}

#[unsafe(no_mangle)]
pub extern "system" fn MoveToEx(hdc: Handle, x: i32, y: i32, prev: *mut [i32; 2]) -> i32 {
    with_dc(hdc, |dc, _| {
        if !prev.is_null() {
            // SAFETY: the caller's POINT.
            unsafe { *prev = [dc.pos.0, dc.pos.1] };
        }
        dc.pos = (x, y);
        1
    })
    .unwrap_or(0)
}

/// GetCurrentPositionEx: the current position (MoveToEx, LineTo), in
/// logical coordinates.
#[unsafe(no_mangle)]
pub extern "system" fn GetCurrentPositionEx(hdc: Handle, out: *mut [i32; 2]) -> i32 {
    if out.is_null() {
        return 0;
    }
    with_dc(hdc, |dc, _| {
        // SAFETY: the caller's POINT.
        unsafe { *out = [dc.pos.0, dc.pos.1] };
        1
    })
    .unwrap_or(0)
}

/// LineTo: a line from the current position to (x, y), the end point
/// excluded (Bresenham), in the pen's colour and width.
#[unsafe(no_mangle)]
pub extern "system" fn LineTo(hdc: Handle, x: i32, y: i32) -> i32 {
    with_dc(hdc, |dc, slots| {
        let (x0, y0) = dc.device_point(dc.pos.0, dc.pos.1);
        let (x1, y1) = dc.device_point(x, y);
        dc.pos = (x, y);
        let Some((c, w)) = pen(dc, slots) else { return 1 };
        crate::shapes::line(dc, x0, y0, x1, y1, c, w);
        1
    })
    .unwrap_or(0)
}

// ---- Bitmaps ----

/// A 32-bit device-dependent bitmap (shown as `bpp` deep), black.
pub(crate) fn new_ddb(w: i32, h: i32, bpp: u16) -> Handle {
    if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
        return core::ptr::null_mut();
    }
    let bits = alloc(w as usize * h as usize * 4);
    if bits.is_null() {
        return core::ptr::null_mut();
    }
    let surface = Surface {
        bits,
        width: w,
        height: h,
        stride: w * 4,
        bpp: 32,
        palette: [0, 0x00ff_ffff],
        bottom_up: false,
        mono: bpp == 1,
        bounds: core::ptr::null(),
    };
    new_object(Object::Bitmap(Bitmap {
        dimension: (0, 0),
        surface,
        bpp,
        dib: false,
        owned: true,
        view: core::ptr::null_mut(),
    }))
}

/// CreateCompatibleBitmap: like the DC's surface (a memory DC with the
/// default 1 x 1 bitmap: monochrome, as documented); 0 x 0: a 1 x 1
/// monochrome bitmap.
#[unsafe(no_mangle)]
pub extern "system" fn CreateCompatibleBitmap(hdc: Handle, w: i32, h: i32) -> Handle {
    let Some(is_mono) = with_dc(hdc, |dc, _| dc.kind == DcKind::Memory && dc.surface.mono) else {
        return core::ptr::null_mut();
    };
    if w == 0 || h == 0 {
        return new_ddb(1, 1, 1);
    }
    new_ddb(w, h, if is_mono { 1 } else { 32 })
}

/// CreateBitmapIndirect(BITMAP): CreateBitmap with its width, height,
/// planes, bits per pixel and bits.
#[unsafe(no_mangle)]
pub extern "system" fn CreateBitmapIndirect(bm: *const u8) -> Handle {
    if bm.is_null() {
        return core::ptr::null_mut();
    }
    /// BITMAP (bmBits at 24 on x64, 20 on x86).
    #[repr(C)]
    struct Bitmap {
        kind: i32,
        width: i32,
        height: i32,
        width_bytes: i32,
        planes: u16,
        bpp: u16,
        bits: *const u8,
    }
    // SAFETY: the caller's BITMAP.
    let b = unsafe { bm.cast::<Bitmap>().read_unaligned() };
    CreateBitmap(b.width, b.height, u32::from(b.planes), u32::from(b.bpp), b.bits)
}

/// CreateBitmap(w, h, planes, bpp, bits): 1-bit (rows padded to 16 bits,
/// set bits white) or 32-bit bitmaps; others are kept as 32-bit.
#[unsafe(no_mangle)]
pub extern "system" fn CreateBitmap(
    w: i32,
    h: i32,
    _planes: u32,
    bpp: u32,
    bits: *const u8,
) -> Handle {
    let shown = if bpp == 1 { 1 } else { 32 };
    let hb = new_ddb(w, h, shown);
    if hb.is_null() || bits.is_null() {
        return hb;
    }
    let Some(i) = slot_of(hb) else { return hb };
    let surface = with(|slots, _| match slots[i] {
        Object::Bitmap(b) => b.surface,
        _ => Surface::NONE,
    });
    for y in 0..h {
        for x in 0..w {
            // SAFETY: the caller's bits for w x h at this depth.
            let c = unsafe {
                match bpp {
                    1 => {
                        let row = ((w + 15) / 16) * 2;
                        let byte = *bits.add((y * row + x / 8) as usize);
                        if byte & (0x80 >> (x % 8)) != 0 { 0x00ff_ffff } else { 0 }
                    }
                    32 => {
                        bits.add(((y * w + x) * 4) as usize).cast::<u32>().read_unaligned()
                            & 0x00ff_ffff
                    }
                    _ => 0,
                }
            };
            surface.put(x, y, c);
        }
    }
    hb
}

/// BITMAPINFOHEADER's fields that matter here.
#[repr(C)]
pub struct BitmapInfoHeader {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
    x_ppm: i32,
    y_ppm: i32,
    clr_used: u32,
    clr_important: u32,
}

/// CreateDIBSection(hdc, info, usage, &bits, section, offset): a 1-, 24-
/// or 32-bit DIB (1-bit: with its two-colour palette) (BI_RGB, or
/// BI_BITFIELDS with the usual masks) in memory of its own, or with a
/// file mapping `section`, in a view of it from `offset` (a multiple of
/// 4, as on Windows; the view is unmapped with the bitmap: another
/// process sharing the section sees the pixels); `bits` receives it.
#[unsafe(no_mangle)]
pub extern "system" fn CreateDIBSection(
    _hdc: Handle,
    info: *const BitmapInfoHeader,
    _usage: u32,
    bits: *mut *mut u8,
    section: Handle,
    offset: u32,
) -> Handle {
    if info.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: the caller's BITMAPINFO.
    let h = unsafe { &*info };
    if !section.is_null() && !offset.is_multiple_of(4) {
        return core::ptr::null_mut();
    }
    if ![1, 24, 32].contains(&h.bit_count) || (h.compression != 0 && h.compression != 3) {
        unsupported(b"gdi32.dll!CreateDIBSection(format)", u64::from(h.bit_count));
        return core::ptr::null_mut();
    }
    let (w, height) = (h.width, h.height.unsigned_abs() as i32);
    if w <= 0 || height == 0 || w > 16384 || height > 16384 {
        return core::ptr::null_mut();
    }
    let stride = ((w * i32::from(h.bit_count) + 31) / 32) * 4;
    // A 1-bit DIB's two colours (RGBQUADs after the header: blue, green,
    // red, reserved, which read as 0x00RRGGBB).
    let mut palette = [0, 0x00ff_ffff];
    if h.bit_count == 1 {
        let entries = if h.clr_used == 0 { 2 } else { (h.clr_used as usize).min(2) };
        for (i, e) in palette.iter_mut().enumerate().take(entries) {
            // SAFETY: the caller's colour table after the header.
            *e = unsafe {
                info.cast::<u8>().add(h.size as usize + 4 * i).cast::<u32>().read_unaligned()
            } & 0x00ff_ffff;
        }
    }
    let size = stride as usize * height as usize;
    let (memory, view) = if section.is_null() {
        (alloc(size), core::ptr::null_mut())
    } else {
        // Views start on the 64 KiB allocation granularity.
        let base = offset & !0xffff;
        let skip = (offset - base) as usize;
        // SAFETY: a plain call; FILE_MAP_READ | FILE_MAP_WRITE.
        let view: *mut u8 =
            unsafe { crate::MapViewOfFile(section, 6, 0, base, skip + size).cast() };
        // SAFETY: inside the view just mapped.
        (if view.is_null() { view } else { unsafe { view.add(skip) } }, view)
    };
    if memory.is_null() {
        return core::ptr::null_mut();
    }
    let surface = Surface {
        bits: memory,
        width: w,
        height,
        stride,
        bpp: h.bit_count,
        palette,
        bottom_up: h.height > 0,
        mono: false,
        bounds: core::ptr::null(),
    };
    let hb = new_object(Object::Bitmap(Bitmap {
        dimension: (0, 0),
        surface,
        bpp: h.bit_count,
        dib: true,
        owned: view.is_null(),
        view,
    }));
    if !bits.is_null() {
        // SAFETY: the caller's pointer.
        unsafe { *bits = if hb.is_null() { core::ptr::null_mut() } else { memory } };
    }
    hb
}

/// The source DC's state for a blit (None: not a DC).
pub(crate) fn source(hdc: Handle) -> Option<Dc> {
    let i = slot_of(hdc)?;
    with(|slots, _| match slots[i] {
        Object::Dc(d) => Some(d),
        _ => None,
    })
}

/// BitBlt: StretchBlt without stretching.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn BitBlt(
    dst: Handle,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    src: Handle,
    sx: i32,
    sy: i32,
    rop: u32,
) -> i32 {
    StretchBlt(dst, x, y, w, h, src, sx, sy, w, h, rop)
}

/// StretchBlt: each destination pixel from the nearest source pixel
/// (negative sizes mirror), combined by the raster operation with the
/// brush and the destination. Overlapping copies within one surface read
/// a snapshot of the source rows first when they overlap.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn StretchBlt(
    dst: Handle,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    src: Handle,
    sx: i32,
    sy: i32,
    sw: i32,
    sh: i32,
    rop: u32,
) -> i32 {
    let needs_source = uses_source(rop);
    let s = if needs_source {
        match source(src) {
            Some(s) => Some(s),
            None => return 0,
        }
    } else {
        None
    };
    if w == 0 || h == 0 || (needs_source && (sw == 0 || sh == 0)) {
        return 1;
    }
    with_dc(dst, |dc, slots| {
        let p = brush(dc, slots).unwrap_or(0);
        let (dx0, dy0) = dc.device_point(x, y);
        let (ssx, ssy) = s.map_or((0, 0), |s| s.device_point(sx, sy));
        // Same surface, overlapping: go in the direction that reads source
        // pixels before they are written (plain copies only, no stretch).
        let same = s.is_some_and(|s| s.surface.bits == dc.surface.bits);
        let backwards_y = same && dy0 > ssy;
        let backwards_x = same && dx0 > ssx;
        let (aw, ah) = (w.abs(), h.abs());
        let raw_copy = rop == SRCCOPY
            && dc.surface.bpp == 32
            && !dc.surface.mono
            && s.is_some_and(|s| s.surface.bpp == 32 && !s.surface.mono);
        for j in 0..ah {
            let j = if backwards_y { ah - 1 - j } else { j };
            let ty = if h < 0 { dy0 - 1 - j } else { dy0 + j };
            for i in 0..aw {
                let i = if backwards_x { aw - 1 - i } else { i };
                let tx = if w < 0 { dx0 - 1 - i } else { dx0 + i };
                if !dc.visible(tx, ty) {
                    continue;
                }
                let sv = match s {
                    Some(s) => {
                        let fx = ssx + (i * sw.abs() / aw) * sw.signum();
                        let fy = ssy + (j * sh.abs() / ah) * sh.signum();
                        // A copy between 32-bit surfaces keeps the fourth
                        // byte (an alpha AlphaBlend reads later).
                        if raw_copy {
                            dc.surface.put_raw(tx, ty, s.surface.get_raw(fx, fy).unwrap_or(0));
                            continue;
                        }
                        s.surface.get(fx, fy).unwrap_or(0)
                    }
                    None => 0,
                };
                let d = dc.surface.get(tx, ty).unwrap_or(0);
                dc.surface.put(tx, ty, rop3(rop, p, sv, d));
            }
        }
        1
    })
    .unwrap_or(0)
}

// ---- Text ----

fn font_of(dc: &Dc, slots: &[Object]) -> LogFont {
    match slots[dc.font] {
        Object::Font(f) => f,
        _ => LogFont::default_gui(),
    }
}

/// SetTextAlign: TA_LEFT/RIGHT/CENTER (0/2/6) and TA_TOP/BOTTOM/BASELINE
/// (0/8/24); the previous value.
#[unsafe(no_mangle)]
pub extern "system" fn SetTextAlign(hdc: Handle, align: u32) -> u32 {
    with_dc(hdc, |dc, _| core::mem::replace(&mut dc.align, align)).unwrap_or(0xffff_ffff)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetTextAlign(hdc: Handle) -> u32 {
    with_dc(hdc, |dc, _| dc.align).unwrap_or(0xffff_ffff)
}

/// Draws `text` at logical (x, y) by the alignment: OPAQUE fills the
/// cells with the background first; each glyph's coverage blends the
/// text colour; underline and strike-out lines. `dx` gives each
/// character's advance instead of the font's (ExtTextOut's lpDx); `clip`
/// is a device rectangle the glyphs stay in (ETO_CLIPPED).
fn draw_text(
    dc: &Dc,
    f: &LogFont,
    x: i32,
    y: i32,
    text: &[font::Mark],
    dx: Option<&[i32]>,
    clip: Option<[i32; 4]>,
) {
    let m = font::metrics(f);
    // SetTextCharacterExtra's spacing is added to every character's
    // advance, the last one included, which is what the text extent
    // measured on Windows says (`gdi32_test`, the older calls section).
    let advance = |n: usize, c: font::Mark| {
        dc.char_extra
            + match dx {
                Some(d) => d.get(n).copied().unwrap_or(0),
                None => m.advance_mark(c),
            }
    };
    let width: i32 = text.iter().enumerate().map(|(n, &c)| advance(n, c)).sum();
    let x = match dc.align & 6 {
        2 => x - width,
        6 => x - width / 2,
        _ => x,
    };
    let y = match dc.align & 24 {
        8 => y - m.height,
        24 => y - m.ascent,
        _ => y,
    };
    let (x, y) = dc.device_point(x, y);
    let inside = |px: i32, py: i32| {
        clip.is_none_or(|[l, t, r, b]| px >= l && py >= t && px < r && py < b) && dc.visible(px, py)
    };
    if dc.mode == 2 {
        dc.fill(x, y, width, m.height, dc.background);
    }
    let mut gx = x;
    for (n, &c) in text.iter().enumerate() {
        m.glyph_mark(c, |xx, yy, t| {
            let (px, py) = (gx + xx, y + yy);
            if inside(px, py) {
                let bg = dc.surface.get(px, py).unwrap_or(0);
                dc.surface.put(px, py, crate::surface::blend(bg, dc.text, t));
            }
        });
        gx += advance(n, c);
    }
    let thickness = (m.height / 16).max(1);
    if m.underline {
        dc.fill(x, y + m.ascent + 1, width, thickness, dc.text);
    }
    if m.strike_out {
        dc.fill(x, y + m.ascent * 2 / 3, width, thickness, dc.text);
    }
}

/// UTF-16 to characters (at most `out.len()`).
fn chars(text: &[u16], out: &mut [font::Mark]) -> usize {
    let mut n = 0;
    for c in char::decode_utf16(text.iter().copied()) {
        if n == out.len() {
            break;
        }
        out[n] = font::Mark::Char(c.unwrap_or('?'));
        n += 1;
    }
    n
}

/// The same buffer filled from ETO_GLYPH_INDEX text, whose units are
/// the font's glyph indices and not characters.
fn glyph_marks(text: &[u16], out: &mut [font::Mark]) -> usize {
    let n = text.len().min(out.len());
    for (to, &id) in out.iter_mut().zip(text).take(n) {
        *to = font::Mark::Glyph(id);
    }
    n
}

fn wide<'a>(text: *const u16, n: i32) -> Option<&'a [u16]> {
    if n < 0 || (text.is_null() && n > 0) {
        return None;
    }
    // SAFETY: the caller's `n` characters.
    Some(if n == 0 { &[] } else { unsafe { core::slice::from_raw_parts(text, n as usize) } })
}

#[unsafe(no_mangle)]
pub extern "system" fn TextOutW(hdc: Handle, x: i32, y: i32, text: *const u16, n: i32) -> i32 {
    let Some(s) = wide(text, n) else { return 0 };
    let mut buf = [font::Mark::Char('\0'); 512];
    let count = chars(s, &mut buf);
    with_dc(hdc, |dc, slots| {
        let f = font_of(dc, slots);
        draw_text(dc, &f, x, y, &buf[..count], None, None);
        1
    })
    .unwrap_or(0)
}

/// TextOutA: the ANSI code page is UTF-8 here.
#[unsafe(no_mangle)]
pub extern "system" fn TextOutA(hdc: Handle, x: i32, y: i32, text: *const u8, n: i32) -> i32 {
    if n < 0 || (text.is_null() && n > 0) {
        return 0;
    }
    // SAFETY: the caller's `n` bytes.
    let s = if n == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(text, n as usize) } };
    let text = core::str::from_utf8(s).unwrap_or("?");
    let mut buf = [font::Mark::Char('\0'); 512];
    let mut count = 0;
    for c in text.chars().take(buf.len()) {
        buf[count] = font::Mark::Char(c);
        count += 1;
    }
    with_dc(hdc, |dc, slots| {
        let f = font_of(dc, slots);
        draw_text(dc, &f, x, y, &buf[..count], None, None);
        1
    })
    .unwrap_or(0)
}

/// ExtTextOutW(hdc, x, y, options, rect, text, n, dx): ETO_OPAQUE (2)
/// fills `rect` with the background colour first, ETO_CLIPPED (4) keeps
/// the glyphs in it; `dx` gives each character's advance (ETO_PDY's
/// pairs are not supported). ETO_GLYPH_INDEX (0x10) text is the font's
/// own glyph indices, drawn as they are.
#[unsafe(no_mangle)]
pub extern "system" fn ExtTextOutW(
    hdc: Handle,
    x: i32,
    y: i32,
    options: u32,
    rect: *const [i32; 4],
    text: *const u16,
    n: u32,
    dx: *const i32,
) -> i32 {
    let Ok(n) = i32::try_from(n) else { return 0 };
    let Some(s) = wide(text, n) else { return 0 };
    let mut buf = [font::Mark::Char('\0'); 512];
    // ETO_GLYPH_INDEX: the program has chosen the glyphs itself
    // (GetGlyphIndicesW, or Uniscribe's shaping), so the units are
    // indices into the font and not characters.
    let count =
        if options & ETO_GLYPH_INDEX != 0 { glyph_marks(s, &mut buf) } else { chars(s, &mut buf) };
    let dx = if dx.is_null() || options & 0x2000 != 0 {
        None
    } else {
        // SAFETY: the caller's array of `n` advances.
        Some(unsafe { core::slice::from_raw_parts(dx, n as usize) })
    };
    if options & 0x2000 != 0 && !dx.is_some() {
        crate::unsupported(b"gdi32.dll!ExtTextOutW ETO_PDY", u64::from(options));
    }
    // SAFETY: the caller's RECT when given.
    let rect = if rect.is_null() { None } else { Some(unsafe { *rect }) };
    with_dc(hdc, |dc, slots| {
        let device = rect.map(|[l, t, r, b]| {
            let (l, t) = dc.device_point(l, t);
            let (r, b) = dc.device_point(r, b);
            [l, t, r, b]
        });
        if let Some([l, t, r, b]) = device
            && options & 2 != 0
        {
            dc.fill(l, t, r - l, b - t, dc.background);
        }
        let f = font_of(dc, slots);
        let clip = if options & 4 != 0 { device } else { None };
        draw_text(dc, &f, x, y, &buf[..count], dx, clip);
        1
    })
    .unwrap_or(0)
}

/// ETO_GLYPH_INDEX: the text is glyph indices.
const ETO_GLYPH_INDEX: u32 = 0x10;
/// GGI_MARK_NONEXISTING_GLYPHS: a character the font has no glyph for is
/// 0xffff rather than 0.
const GGI_MARK_NONEXISTING_GLYPHS: u32 = 1;
/// GDI_ERROR, what the glyph calls answer a bad argument with.
const GDI_ERROR: i32 = -1;

/// GetGlyphIndicesW(hdc, text, n, out, flags): the font's glyph for each
/// character, which a program asks for to shape or draw text itself
/// (wwlib.dll imports it; Uniscribe's ScriptGetCMap is the same
/// question). A character the font has no glyph for is 0 -- the font's
/// .notdef -- or 0xffff with GGI_MARK_NONEXISTING_GLYPHS, and either way
/// the count answers for every character asked about. No characters, or
/// no buffer, is GDI_ERROR (all measured on Windows, `gdi32_test`).
#[unsafe(no_mangle)]
pub extern "system" fn GetGlyphIndicesW(
    hdc: Handle,
    text: *const u16,
    n: i32,
    out: *mut u16,
    flags: u32,
) -> i32 {
    if out.is_null() || n <= 0 {
        return GDI_ERROR;
    }
    let Some(s) = wide(text, n) else { return GDI_ERROR };
    let mut buf = [font::Mark::Char('\0'); 512];
    let count = chars(s, &mut buf);
    with_dc(hdc, |dc, slots| {
        let m = font::metrics(&font_of(dc, slots));
        for (i, &mark) in buf[..count].iter().enumerate() {
            let font::Mark::Char(c) = mark else { continue };
            let id = m.glyph_id(c);
            let id = if id == 0 && flags & GGI_MARK_NONEXISTING_GLYPHS != 0 { 0xffff } else { id };
            // SAFETY: the caller's buffer of `n` words, i < n.
            unsafe { out.add(i).write(id) };
        }
        count as i32
    })
    .unwrap_or(GDI_ERROR)
}

/// The glyphs a `first`/`count`/list triple names: a list when given,
/// else the `count` indices from `first` (what GetCharWidthI and
/// GetCharABCWidthsI take).
fn glyph_run(first: u32, count: u32, glyphs: *const u16, f: impl FnMut(usize, u16)) -> bool {
    let mut f = f;
    let count = count as usize;
    if glyphs.is_null() {
        for i in 0..count {
            let Ok(id) = u16::try_from(first as usize + i) else { return false };
            f(i, id);
        }
        return true;
    }
    // SAFETY: the caller's array of `count` glyph indices.
    let list = unsafe { core::slice::from_raw_parts(glyphs, count) };
    for (i, &id) in list.iter().enumerate() {
        f(i, id);
    }
    true
}

/// GetCharWidthI(hdc, first, count, glyphs, widths): the advance of each
/// glyph, by index (wwlib.dll's text layout asks for these).
#[unsafe(no_mangle)]
pub extern "system" fn GetCharWidthI(
    hdc: Handle,
    first: u32,
    count: u32,
    glyphs: *const u16,
    widths: *mut i32,
) -> i32 {
    if widths.is_null() || count == 0 {
        return 0;
    }
    with_dc(hdc, |dc, slots| {
        let m = font::metrics(&font_of(dc, slots));
        let ok = glyph_run(first, count, glyphs, |i, id| {
            // SAFETY: the caller's array of `count` widths, i < count.
            unsafe { widths.add(i).write(m.advance_of_glyph(id)) };
        });
        i32::from(ok)
    })
    .unwrap_or(0)
}

/// GetCharABCWidthsI(hdc, first, count, glyphs, abc): each glyph's A, B
/// and C widths, which add up to its advance.
#[unsafe(no_mangle)]
pub extern "system" fn GetCharABCWidthsI(
    hdc: Handle,
    first: u32,
    count: u32,
    glyphs: *const u16,
    abc: *mut [i32; 3],
) -> i32 {
    if abc.is_null() || count == 0 {
        return 0;
    }
    with_dc(hdc, |dc, slots| {
        let m = font::metrics(&font_of(dc, slots));
        let ok = glyph_run(first, count, glyphs, |i, id| {
            let (a, b, c) = m.abc_of_glyph(id);
            // SAFETY: the caller's array of `count` ABCs, i < count.
            unsafe { abc.add(i).write([a, b, c]) };
        });
        i32::from(ok)
    })
    .unwrap_or(0)
}

/// GetCharABCWidthsW(hdc, first, last, abc): the same for a range of
/// characters, through their glyphs. The range is inclusive, and a
/// character the font has no glyph for gets its .notdef's widths, as a
/// drawn one would.
#[unsafe(no_mangle)]
pub extern "system" fn GetCharABCWidthsW(
    hdc: Handle,
    first: u32,
    last: u32,
    abc: *mut [i32; 3],
) -> i32 {
    if abc.is_null() || last < first {
        return 0;
    }
    with_dc(hdc, |dc, slots| {
        let m = font::metrics(&font_of(dc, slots));
        for (i, code) in (first..=last).enumerate() {
            let id = char::from_u32(code).map_or(0, |c| m.glyph_id(c));
            let (a, b, c) = m.abc_of_glyph(id);
            // SAFETY: the caller's array of last - first + 1 ABCs.
            unsafe { abc.add(i).write([a, b, c]) };
        }
        1
    })
    .unwrap_or(0)
}

/// GetTextExtentExPointW(hdc, text, n, max, fit, dx, size): the extent,
/// and in `fit` how many characters fit in `max` (when `fit` is given;
/// otherwise `max` is ignored). `dx` gets each prefix's width, only for
/// the characters that fit when `fit` is given (documented: "fills the
/// array with extents only for as many characters as are specified by
/// the lpnFit parameter"; Windows 11 25H2 left dx[7] unwritten for a fit
/// of 4).
#[unsafe(no_mangle)]
pub extern "system" fn GetTextExtentExPointW(
    hdc: Handle,
    text: *const u16,
    n: i32,
    max: i32,
    fit: *mut i32,
    dx: *mut i32,
    size: *mut [i32; 2],
) -> i32 {
    let Some(s) = wide(text, n) else { return 0 };
    if size.is_null() {
        return 0;
    }
    let mut buf = [font::Mark::Char('\0'); 512];
    let count = chars(s, &mut buf);
    with_dc(hdc, |dc, slots| {
        let m = font::metrics(&font_of(dc, slots));
        let (mut total, mut fits) = (0, 0);
        for (i, &c) in buf[..count].iter().enumerate() {
            total += m.advance_mark(c);
            if total <= max {
                fits = i as i32 + 1;
            }
            if !dx.is_null() && (fit.is_null() || total <= max) {
                // SAFETY: the caller's array of `n` widths.
                unsafe { dx.add(i).write(total) };
            }
        }
        // SAFETY: the caller's SIZE and count.
        unsafe {
            *size = [total, m.height];
            if !fit.is_null() {
                fit.write(fits);
            }
        }
        1
    })
    .unwrap_or(0)
}

/// GetTextExtentPoint32W: the characters' advances by the font's height.
#[unsafe(no_mangle)]
pub extern "system" fn GetTextExtentPoint32W(
    hdc: Handle,
    text: *const u16,
    n: i32,
    size: *mut [i32; 2],
) -> i32 {
    let Some(s) = wide(text, n) else { return 0 };
    if size.is_null() {
        return 0;
    }
    let mut buf = [font::Mark::Char('\0'); 512];
    let count = chars(s, &mut buf);
    with_dc(hdc, |dc, slots| {
        let m = font::metrics(&font_of(dc, slots));
        // SAFETY: the caller's SIZE.
        unsafe { *size = [m.width(&buf[..count]) + dc.char_extra * count as i32, m.height] };
        1
    })
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetTextMetricsW(hdc: Handle, out: *mut font::TextMetricW) -> i32 {
    if out.is_null() {
        return 0;
    }
    with_dc(hdc, |dc, slots| {
        // SAFETY: the caller's TEXTMETRICW.
        unsafe { out.write(font::text_metrics(&font_of(dc, slots))) };
        1
    })
    .unwrap_or(0)
}

/// GetTextCharsetInfo(hdc, sig, flags): the character set the selected
/// font is realized with, and through `sig` the Unicode ranges and code
/// pages its face covers (`font::signature`). `flags` is reserved and
/// not used, as documented; a non-zero one is not an error. Without a DC
/// the answer is DEFAULT_CHARSET with ERROR_INVALID_HANDLE, and the
/// signature is cleared rather than left as it was. Word delay-loads
/// this one while it lays its first text out, so an absent export ends
/// the process on the delay-load helper's 0xc06d007f (ROADMAP OF).
#[unsafe(no_mangle)]
pub extern "system" fn GetTextCharsetInfo(hdc: Handle, sig: *mut [u32; 6], _flags: u32) -> u32 {
    let got = with_dc(hdc, |dc, slots| {
        let font = font_of(dc, slots);
        (u32::from(font::realized_charset(&font)), font::signature(&font))
    });
    let (charset, signature) = got.unwrap_or((u32::from(font::DEFAULT_CHARSET), [0; 6]));
    if !sig.is_null() {
        // SAFETY: the caller's FONTSIGNATURE.
        unsafe { sig.write(signature) };
    }
    if got.is_none() {
        crate::set_last_error(ERROR_INVALID_HANDLE);
    }
    charset
}

/// GetTextCharset: GetTextCharsetInfo without the signature.
#[unsafe(no_mangle)]
pub extern "system" fn GetTextCharset(hdc: Handle) -> u32 {
    GetTextCharsetInfo(hdc, core::ptr::null_mut(), 0)
}

/// GetTextFaceW(hdc, n, buf): the name of the family the selected font
/// realized with -- not the name it asked for, which may be a name no
/// family has: a program is told the face it actually got, and that face
/// is one EnumFontFamiliesExW answers for. The call copies at most `n`
/// characters and always terminates what it copied, and answers with the
/// characters it wrote, the terminator counted; with no buffer it answers
/// the whole length, the terminator counted; with no room (`n` <= 0) it
/// writes nothing and answers 0. All measured on Windows 11 24H2.
#[unsafe(no_mangle)]
pub extern "system" fn GetTextFaceW(hdc: Handle, n: i32, buf: *mut u16) -> i32 {
    with_dc(hdc, |dc, slots| {
        let f = font_of(dc, slots);
        let name = crate::font::family_of(&f).name;
        let len = name.encode_utf16().count();
        if buf.is_null() {
            return len as i32 + 1;
        }
        if n <= 0 {
            return 0;
        }
        let k = len.min((n - 1) as usize);
        for (i, c) in name.encode_utf16().take(k).enumerate() {
            // SAFETY: the caller's buffer of `n` characters; i < n - 1.
            unsafe { *buf.add(i) = c };
        }
        // SAFETY: the caller's buffer of `n` characters; k <= n - 1.
        unsafe { *buf.add(k) = 0 };
        k as i32 + 1
    })
    .unwrap_or(0)
}

// ---- For user32's icons ----

fn bitmap(h: Handle) -> Option<Bitmap> {
    let i = slot_of(h)?;
    with(|slots, _| match slots[i] {
        Object::Bitmap(b) => Some(b),
        _ => None,
    })
}

/// A copy of a bitmap (a device-dependent one of the same size and depth,
/// alpha bytes kept): what GetIconInfo hands out.
#[unsafe(no_mangle)]
pub extern "system" fn GalaCopyBitmap(h: Handle) -> Handle {
    let Some(b) = bitmap(h) else { return core::ptr::null_mut() };
    let s = b.surface;
    let copy = new_ddb(s.width, s.height, if b.bpp == 1 { 1 } else { 32 });
    let Some(c) = bitmap(copy) else { return copy };
    for y in 0..s.height {
        for x in 0..s.width {
            c.surface.put_raw(x, y, s.get_raw(x, y).unwrap_or(0));
        }
    }
    copy
}

/// GalaCutImage(src, sx, sy, sw, sh, mask, mx, my, key, w, h, out): a
/// w x h image (comctl32's image lists) from `src`'s rectangle (sx, sy,
/// sw, sh), scaled by the nearest pixel, as a 32-bit colour bitmap (alpha
/// bytes kept) and a monochrome mask (white: transparent). The mask comes
/// from `mask` at (mx, my) when given, else from the colour `key` (a
/// COLORREF; CLR_NONE: opaque); transparent pixels are black in the
/// colour bitmap. `out` receives [colour, mask].
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn GalaCutImage(
    src: Handle,
    sx: i32,
    sy: i32,
    sw: i32,
    sh: i32,
    mask: Handle,
    mx: i32,
    my: i32,
    key: u32,
    w: i32,
    h: i32,
    out: *mut [Handle; 2],
) -> i32 {
    let Some(s) = bitmap(src) else { return 0 };
    if out.is_null() || w <= 0 || h <= 0 || sw <= 0 || sh <= 0 {
        return 0;
    }
    let m = if mask.is_null() { None } else { bitmap(mask) };
    let key = (key != 0xffff_ffff).then(|| crate::pixel(key));
    let color = new_ddb(w, h, 32);
    let bits = new_ddb(w, h, 1);
    let (Some(c), Some(k)) = (bitmap(color), bitmap(bits)) else {
        crate::DeleteObject(color);
        crate::DeleteObject(bits);
        return 0;
    };
    for y in 0..h {
        for x in 0..w {
            let (ox, oy) = (x * sw / w, y * sh / h);
            let v = if s.bpp == 1 {
                s.surface.get(sx + ox, sy + oy).unwrap_or(0)
            } else {
                s.surface.get_raw(sx + ox, sy + oy).unwrap_or(0)
            };
            let clear = match (m, key) {
                (Some(m), _) => m.surface.get(mx + ox, my + oy).unwrap_or(0) & 0xff_ffff != 0,
                (None, Some(key)) => v & 0x00ff_ffff == key,
                (None, None) => false,
            };
            c.surface.put_raw(x, y, if clear { 0 } else { v });
            k.surface.put(x, y, if clear { 0x00ff_ffff } else { 0 });
        }
    }
    // SAFETY: the caller's two handles.
    unsafe { *out = [color, bits] };
    1
}

/// Draws an icon at logical (x, y), stretched to cx x cy (0: its size):
/// with a colour bitmap that has alpha, blended by it; otherwise the
/// destination ANDed with the mask, then XORed with the colour (a
/// monochrome icon: the mask's top half ANDs, its bottom half XORs).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn GalaDrawIcon(
    hdc: Handle,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    color: Handle,
    mask: Handle,
    _flags: u32,
) -> i32 {
    let Some(m) = bitmap(mask) else { return 0 };
    let c = bitmap(color);
    let (w, h) =
        (m.surface.width, if c.is_some() { m.surface.height } else { m.surface.height / 2 });
    if w <= 0 || h <= 0 {
        return 0;
    }
    let (cx, cy) = (if cx <= 0 { w } else { cx }, if cy <= 0 { h } else { cy });
    let alpha = c.is_some_and(|c| {
        c.surface.bpp == 32
            && (0..c.surface.height).any(|yy| {
                (0..c.surface.width).any(|xx| c.surface.get_raw(xx, yy).unwrap_or(0) >> 24 != 0)
            })
    });
    with_dc(hdc, |dc, _| {
        let (dx, dy) = dc.device_point(x, y);
        for j in 0..cy {
            for i in 0..cx {
                let (px, py) = (dx + i, dy + j);
                if !dc.visible(px, py) {
                    continue;
                }
                let (sx, sy) = (i * w / cx, j * h / cy);
                let d = dc.surface.get(px, py).unwrap_or(0);
                let out = match c {
                    Some(c) if alpha => {
                        let v = c.surface.get_raw(sx, sy).unwrap_or(0);
                        crate::surface::blend(d, v & 0x00ff_ffff, (v >> 24) as u8)
                    }
                    Some(c) => {
                        let and = m.surface.get(sx, sy).unwrap_or(0);
                        (d & and) ^ c.surface.get(sx, sy).unwrap_or(0)
                    }
                    None => {
                        let and = m.surface.get(sx, sy).unwrap_or(0);
                        (d & and) ^ m.surface.get(sx, sy + h).unwrap_or(0)
                    }
                };
                dc.surface.put(px, py, out);
            }
        }
        1
    })
    .unwrap_or(0)
}

// ---- The ANSI forms (the ANSI code page is UTF-8 here) ----

/// `n` bytes of the caller's UTF-8 text as UTF-16 units in `out`, and for
/// each unit the number of bytes it came from (the second unit of a
/// surrogate pair: 0); the unit count. None when it does not fit.
fn ansi_units(
    text: *const u8,
    n: i32,
    out: &mut [u16; 512],
    from: &mut [u8; 512],
) -> Option<usize> {
    if n < 0 || (text.is_null() && n > 0) {
        return None;
    }
    // SAFETY: the caller's `n` bytes.
    let s = if n == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(text, n as usize) } };
    let mut count = 0;
    for chunk in s.utf8_chunks() {
        let valid = chunk.valid().chars().map(|c| (c, c.len_utf8() as u8));
        let invalid = chunk.invalid().iter().map(|_| ('\u{fffd}', 1u8));
        for (c, bytes) in valid.chain(invalid) {
            let mut units = [0u16; 2];
            let u = c.encode_utf16(&mut units);
            if count + u.len() > out.len() {
                return None;
            }
            for (k, &unit) in u.iter().enumerate() {
                out[count] = unit;
                from[count] = if k == 0 { bytes } else { 0 };
                count += 1;
            }
        }
    }
    Some(count)
}

/// ExtTextOutA: ExtTextOutW of the text; `dx` has an advance per byte
/// (a character's are added up).
#[unsafe(no_mangle)]
pub extern "system" fn ExtTextOutA(
    hdc: Handle,
    x: i32,
    y: i32,
    options: u32,
    rect: *const [i32; 4],
    text: *const u8,
    n: u32,
    dx: *const i32,
) -> i32 {
    let (mut w, mut from) = ([0u16; 512], [0u8; 512]);
    let Some(count) = ansi_units(text, n as i32, &mut w, &mut from) else { return 0 };
    let mut wdx = [0i32; 512];
    let mut at = 0;
    if !dx.is_null() {
        if options & 0x2000 != 0 {
            crate::unsupported(b"gdi32.dll!ExtTextOutA ETO_PDY", u64::from(options));
        }
        for (k, &bytes) in from[..count].iter().enumerate() {
            for _ in 0..bytes {
                // SAFETY: the caller's array of an advance per byte.
                wdx[k] += unsafe { *dx.add(at) };
                at += 1;
            }
        }
    }
    let wdx = if dx.is_null() { core::ptr::null() } else { wdx.as_ptr() };
    ExtTextOutW(hdc, x, y, options & !0x2000, rect, w.as_ptr(), count as u32, wdx)
}

/// GetTextExtentPoint32A: GetTextExtentPoint32W of the text.
#[unsafe(no_mangle)]
pub extern "system" fn GetTextExtentPoint32A(
    hdc: Handle,
    text: *const u8,
    n: i32,
    size: *mut [i32; 2],
) -> i32 {
    let (mut w, mut from) = ([0u16; 512], [0u8; 512]);
    let Some(count) = ansi_units(text, n, &mut w, &mut from) else { return 0 };
    GetTextExtentPoint32W(hdc, w.as_ptr(), count as i32, size)
}

/// GetTextExtentExPointA: GetTextExtentExPointW of the text; `fit` counts
/// bytes and `dx` has an extent per byte (each byte of a character has
/// the extent up to its end), for the bytes that fit when `fit` is given.
#[unsafe(no_mangle)]
pub extern "system" fn GetTextExtentExPointA(
    hdc: Handle,
    text: *const u8,
    n: i32,
    max: i32,
    fit: *mut i32,
    dx: *mut i32,
    size: *mut [i32; 2],
) -> i32 {
    let (mut w, mut from) = ([0u16; 512], [0u8; 512]);
    let Some(count) = ansi_units(text, n, &mut w, &mut from) else { return 0 };
    let (mut wfit, mut wdx) = (0i32, [0i32; 512]);
    let wfit_ptr: *mut i32 = if fit.is_null() { core::ptr::null_mut() } else { &mut wfit };
    if GetTextExtentExPointW(hdc, w.as_ptr(), count as i32, max, wfit_ptr, wdx.as_mut_ptr(), size)
        == 0
    {
        return 0;
    }
    let mut at = 0;
    let mut fit_bytes = 0;
    for (k, &bytes) in from[..count].iter().enumerate() {
        if (k as i32) < wfit {
            fit_bytes += i32::from(bytes);
        }
        // A surrogate pair's extent is at its second unit.
        let extent = if k + 1 < count && from[k + 1] == 0 { wdx[k + 1] } else { wdx[k] };
        let fits = fit.is_null() || (k as i32) < wfit;
        for _ in 0..bytes {
            if !dx.is_null() && fits {
                // SAFETY: the caller's array of an extent per byte.
                unsafe { dx.add(at).write(extent) };
            }
            at += 1;
        }
    }
    if !fit.is_null() {
        // SAFETY: the caller's output.
        unsafe { fit.write(fit_bytes) };
    }
    1
}

/// TEXTMETRICA: TEXTMETRICW with the four characters as bytes.
#[repr(C)]
pub struct TextMetricA {
    numbers: [i32; 11],
    chars: [u8; 4],
    flags: [u8; 5],
}

/// GetTextMetricsA: GetTextMetricsW's, the first, last, default and
/// break characters as bytes (at most 0xff).
#[unsafe(no_mangle)]
pub extern "system" fn GetTextMetricsA(hdc: Handle, out: *mut TextMetricA) -> i32 {
    if out.is_null() {
        return 0;
    }
    // SAFETY: zeroed is a valid TEXTMETRICW.
    let mut w: font::TextMetricW = unsafe { core::mem::zeroed() };
    if GetTextMetricsW(hdc, &mut w) == 0 {
        return 0;
    }
    // SAFETY: the caller's TEXTMETRICA.
    unsafe { out.write(narrow(&w)) };
    1
}

/// TEXTMETRICA from TEXTMETRICW: the first, last, default and break
/// characters as bytes (at most 0xff).
fn narrow(w: &font::TextMetricW) -> TextMetricA {
    let byte = |c: u16| c.min(0xff) as u8;
    TextMetricA {
        numbers: [
            w.height,
            w.ascent,
            w.descent,
            w.internal_leading,
            w.external_leading,
            w.ave_char_width,
            w.max_char_width,
            w.weight,
            w.overhang,
            w.digitized_aspect_x,
            w.digitized_aspect_y,
        ],
        chars: [byte(w.first_char), byte(w.last_char), byte(w.default_char), byte(w.break_char)],
        flags: [w.italic, w.underlined, w.struck_out, w.pitch_and_family, w.char_set],
    }
}

/// OUTLINETEXTMETRIC's fields between the TEXTMETRIC and the names. The
/// same in both forms: only the shorter TEXTMETRICA moves them.
#[repr(C)]
struct OutlineRest {
    filler: u8,
    panose: [u8; 10],
    fs_selection: u32,
    fs_type: u32,
    slope_rise: i32,
    slope_run: i32,
    italic_angle: i32,
    em_square: u32,
    ascent: i32,
    descent: i32,
    line_gap: u32,
    cap_em_height: u32,
    x_height: u32,
    font_box: [i32; 4],
    mac_ascent: i32,
    mac_descent: i32,
    mac_line_gap: u32,
    min_ppem: u32,
    subscript_size: [i32; 2],
    subscript_offset: [i32; 2],
    superscript_size: [i32; 2],
    superscript_offset: [i32; 2],
    strikeout_size: u32,
    strikeout_position: i32,
    underscore_size: i32,
    underscore_position: i32,
}

/// OUTLINETEXTMETRICW (`tm` a TEXTMETRICW) and OUTLINETEXTMETRICA (`tm` a
/// TEXTMETRICA): 232 bytes either way, the four names following the
/// struct. The name fields are byte offsets from the start of the
/// struct, whatever their PSTR declaration says -- measured, and the
/// whole reason a program can copy the answer about.
#[repr(C)]
struct OutlineTextMetric<T> {
    size: u32,
    tm: T,
    rest: OutlineRest,
    names: [usize; 4],
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<OutlineTextMetric<font::TextMetricW>>() == 232);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<OutlineTextMetric<TextMetricA>>() == 232);

fn rest_of(o: &font::Outline) -> OutlineRest {
    OutlineRest {
        filler: 0,
        panose: o.panose,
        fs_selection: o.fs_selection,
        fs_type: o.fs_type,
        slope_rise: o.slope_rise,
        slope_run: o.slope_run,
        italic_angle: o.italic_angle,
        em_square: o.em_square,
        ascent: o.ascent,
        descent: o.descent,
        line_gap: o.line_gap,
        cap_em_height: o.cap_em_height,
        x_height: o.x_height,
        font_box: o.font_box,
        mac_ascent: o.mac_ascent,
        mac_descent: o.mac_descent,
        mac_line_gap: o.mac_line_gap,
        min_ppem: o.min_ppem,
        subscript_size: [o.subscript[0], o.subscript[1]],
        subscript_offset: [o.subscript[2], o.subscript[3]],
        superscript_size: [o.superscript[0], o.superscript[1]],
        superscript_offset: [o.superscript[2], o.superscript[3]],
        strikeout_size: o.strikeout[0].max(0) as u32,
        strikeout_position: o.strikeout[1],
        underscore_size: o.underscore[0],
        underscore_position: o.underscore[1],
    }
}

/// A name the answer carries: a family (31 characters at most) and the
/// style composed into it.
struct Name {
    buf: [u8; 64],
    len: usize,
}

impl Name {
    fn new() -> Name {
        Name { buf: [0; 64], len: 0 }
    }

    fn push(&mut self, s: &str) {
        for &b in s.as_bytes() {
            if self.len < self.buf.len() {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
    }
}

/// The family, face, style and full names, in the order they follow the
/// struct. The face is the family with the style composed into it
/// ("Arial Bold Italic"), a "Regular" leaving it as the family's own
/// name, and the full name is the family and the style in full ("Segoe
/// UI Regular"); a raster face has no style and no full name. Measured
/// on Arial, Segoe UI, Lucida Console and MS Sans Serif -- the vendor's
/// own full name is its to choose ("Monotype:Arial Regular (Microsoft)"),
/// and gala gives the one a well-formed name table gives.
fn outline_names(o: &font::Outline) -> [Name; 4] {
    let mut family = Name::new();
    family.push(o.family);
    let mut face = Name::new();
    face.push(o.family);
    if o.style != "Regular" && !o.style.is_empty() {
        face.push(" ");
        face.push(o.style);
    }
    let mut style = Name::new();
    let mut full = Name::new();
    if !o.style.is_empty() {
        if o.named_italic && o.style != "Regular" {
            style.push(o.style);
            style.push(" ");
        } else if !o.named_italic {
            style.push(o.style);
        }
        full.push(o.family);
        full.push(" ");
        full.push(o.style);
    }
    if o.named_italic {
        face.push(" Italic");
        style.push("Italic");
        full.push(" Italic");
    }
    [family, face, style, full]
}

/// Lays an OUTLINETEXTMETRIC out in the caller's buffer and answers the
/// way GDI does, all of it measured: with no buffer (or no room claimed
/// at all), the size of the whole answer; with room for less than the
/// struct, that many bytes of it and that many as the answer; with room
/// for the struct but not for the names, nothing written and no answer;
/// with room to spare, the whole answer, the rest of the buffer cleared
/// and the size of the answer. The struct's own `otmSize` is the whole
/// answer's size even where only part of it was written.
fn outline_answer<T>(
    buf: *mut u8,
    cb: u32,
    tm: T,
    rest: OutlineRest,
    names: [Name; 4],
    wide: bool,
) -> u32 {
    let base = core::mem::size_of::<OutlineTextMetric<T>>();
    let unit = if wide { 2 } else { 1 };
    let mut offsets = [0; 4];
    let mut at = base;
    for (i, n) in names.iter().enumerate() {
        offsets[i] = at;
        at += (n.len + 1) * unit;
    }
    let total = at;
    if buf.is_null() || cb == 0 {
        return total as u32;
    }
    let cb = cb as usize;
    let head = OutlineTextMetric { size: total as u32, tm, rest, names: offsets };
    let bytes = (&raw const head).cast::<u8>();
    if cb <= base {
        // SAFETY: the head is plain data of `base` bytes, and the
        // caller's buffer holds the `cb` <= `base` copied.
        unsafe { core::ptr::copy_nonoverlapping(bytes, buf, cb) };
        return cb as u32;
    }
    if cb < total {
        return 0;
    }
    // SAFETY: as above, and the buffer holds the whole answer.
    unsafe { core::ptr::copy_nonoverlapping(bytes, buf, base) };
    for (i, n) in names.iter().enumerate() {
        for k in 0..=n.len {
            let c = if k < n.len { n.buf[k] } else { 0 };
            let at = offsets[i] + k * unit;
            // SAFETY: the caller's buffer, which holds `total` > `at`
            // bytes; the wide form's characters are written unaligned
            // because the names follow the struct at a byte offset.
            unsafe {
                if wide {
                    buf.add(at).cast::<u16>().write_unaligned(u16::from(c));
                } else {
                    buf.add(at).write(c);
                }
            }
        }
    }
    // SAFETY: the caller's buffer of `cb` bytes, cleared past the answer.
    unsafe { core::ptr::write_bytes(buf.add(total), 0, cb - total) };
    total as u32
}

/// The ledger row: the family answered for and the size of the answer,
/// so a program building a font list is on the stream whether or not it
/// then says anything itself.
fn note_outline(wide: bool, family: &str, answer: u32) {
    let mut what = [0; 96];
    let mut n = 0;
    {
        let mut put = |s: &[u8]| {
            for &b in s {
                if n < what.len() {
                    what[n] = b;
                    n += 1;
                }
            }
        };
        put(b"gdi32.dll!GetOutlineTextMetrics");
        put(if wide { b"W(" } else { b"A(" });
        put(family.as_bytes());
        put(b")");
    }
    crate::reached(&what[..n], u64::from(answer));
}

/// GetOutlineTextMetricsW(hdc, cb, otm): the metrics of the selected
/// font beyond TEXTMETRICW -- the design box, the typographic and
/// Macintosh ascents, the sub- and superscript boxes, the rules, the
/// PANOSE numbers and the four names. Word's print boot task reads it
/// for the emergency DC's font while it builds its font list
/// (`IfrInitPrint`), and refusing it is the whole of what it reports.
/// `outline_answer` has the buffer rules; `font::outline` the metrics.
#[unsafe(no_mangle)]
pub extern "system" fn GetOutlineTextMetricsW(hdc: Handle, cb: u32, otm: *mut u8) -> u32 {
    with_dc(hdc, |dc, slots| {
        let f = font_of(dc, slots);
        let o = font::outline(&f);
        let answer =
            outline_answer(otm, cb, font::text_metrics(&f), rest_of(&o), outline_names(&o), true);
        note_outline(true, o.family, answer);
        answer
    })
    .unwrap_or(0)
}

/// GetOutlineTextMetricsA: GetOutlineTextMetricsW's answer with the
/// TEXTMETRICA GetTextMetricsA gives and the names as bytes. The struct
/// is the same size either way, so the names start at the same offset
/// and only their own length differs.
#[unsafe(no_mangle)]
pub extern "system" fn GetOutlineTextMetricsA(hdc: Handle, cb: u32, otm: *mut u8) -> u32 {
    with_dc(hdc, |dc, slots| {
        let f = font_of(dc, slots);
        let o = font::outline(&f);
        let tm = narrow(&font::text_metrics(&f));
        let answer = outline_answer(otm, cb, tm, rest_of(&o), outline_names(&o), false);
        note_outline(false, o.family, answer);
        answer
    })
    .unwrap_or(0)
}
