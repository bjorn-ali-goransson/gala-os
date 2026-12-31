//! gdi32.dll over the kernel's drawing (GalaMicroGui, `micro/src/kernel/
//! gui.rs`): device contexts, pens, brushes, fonts and bitmaps are kept
//! here, the pixels there.
//!
//! What is not done is said once (`missing`): raster operations but
//! SRCCOPY, hatched brushes (they are plain) and printing, which fails as
//! where there is no printer.

use crate::ansi::units;
use crate::*;
use core::ptr::null_mut;

/// GalaMicroGui's `what`.
pub const OPEN: u32 = 0;
const FILL: u32 = 1;
const RECTANGLE: u32 = 2;
const ELLIPSE: u32 = 3;
const POLYGON: u32 = 4;
const LINES: u32 = 5;
const TEXT: u32 = 6;
const BLIT: u32 = 7;
const BITMAP: u32 = 8;
const FREE: u32 = 9;
const PIXEL: u32 = 10;
pub const POINTER: u32 = 11;

const NONE: i32 = -1;
const CLR_INVALID: u32 = u32::MAX;

/// What the kernel has of a figure: the surface, its clip, the figure's own.
pub type Block = [i32; 18];

/// RECT.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Rect { left, top, right, bottom }
    }

    pub fn is_empty(&self) -> bool {
        self.left >= self.right || self.top >= self.bottom
    }

    pub fn has(&self, (x, y): (i32, i32)) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }

    pub fn moved(&self, (x, y): (i32, i32)) -> Rect {
        let (l, r) = (self.left.wrapping_add(x), self.right.wrapping_add(x));
        Rect::new(l, self.top.wrapping_add(y), r, self.bottom.wrapping_add(y))
    }

    /// What both cover; all zeros if nothing.
    pub fn and(&self, o: &Rect) -> Rect {
        let (l, t) = (self.left.max(o.left), self.top.max(o.top));
        let r = Rect::new(l, t, self.right.min(o.right), self.bottom.min(o.bottom));
        if r.is_empty() { Rect::default() } else { r }
    }

    /// The smallest around both; an empty one counts for nothing.
    pub fn or(&self, o: &Rect) -> Rect {
        match (self.is_empty(), o.is_empty()) {
            (true, true) => Rect::default(),
            (true, false) => *o,
            (false, true) => *self,
            _ => Rect::new(
                self.left.min(o.left),
                self.top.min(o.top),
                self.right.max(o.right),
                self.bottom.max(o.bottom),
            ),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Pen {
    /// A COLORREF, or `NONE`.
    colour: i32,
    width: i32,
}

#[derive(Clone, Copy)]
pub struct Font {
    /// Which of `FACES`.
    face: usize,
    bold: bool,
}

pub struct Bitmap {
    surface: i32,
    width: i32,
    height: i32,
}

pub struct Dc {
    /// The kernel's surface: 0 is the screen.
    surface: i32,
    origin: (i32, i32),
    /// In the surface's coordinates.
    clip: Rect,
    /// The most it can be.
    whole: Rect,
    pen: Handle,
    brush: Handle,
    font: Handle,
    bitmap: Handle,
    colour: u32,
    background: u32,
    opaque: bool,
    pub memory: bool,
}

/// The faces of the kernel's font (micro/build.rs): width, height, ascent.
const FACES: [(i32, i32, i32); 5] =
    [(6, 12, 9), (8, 16, 12), (12, 24, 19), (16, 32, 26), (32, 64, 52)];

/// Stock objects' handles are this and their number.
const STOCK: Handle = 0x8000;
const NULL_PEN: Handle = STOCK + 8;
const DEFAULT_BITMAP: Handle = STOCK + 21;
pub const DEFAULT_FONT: Handle = STOCK + 13;

/// The system's colours, by COLOR_...'s number.
#[unsafe(no_mangle)]
pub extern "system" fn GetSysColor(n: i32) -> u32 {
    match n {
        1 => 0x80_8000,                              // the desktop
        2 | 13 | 29 => 0x80_0000,                    // the caption, what is selected
        3 | 12 | 16 | 17 => 0x80_8080,               // shadows, what is greyed
        5 | 9 | 14 | 20 => 0xff_ffff,                // a window, text on dark, highlights
        6 | 7 | 8 | 18 | 19 | 21 | 23 => 0,          // text, frames
        24 => 0xe1_ffff,                             // a tip's
        0 | 4 | 10 | 11 | 15 | 22 | 30 => 0xc0_c0c0, // faces
        _ => 0,
    }
}

/// A brush's COLORREF or `NONE`: also a class's COLOR_... + 1.
pub fn brush(h: Handle) -> Option<i32> {
    match h {
        1..=31 => Some(GetSysColor(h as i32 - 1) as i32),
        _ if h >= STOCK => match h - STOCK {
            0 => Some(0xff_ffff),
            1 => Some(0xc0_c0c0),
            2 => Some(0x80_8080),
            3 => Some(0x40_4040),
            4 => Some(0),
            5 => Some(NONE),
            _ => None,
        },
        _ => object::<Brush>(h).map(|b| b.0),
    }
}

pub struct Brush(i32);

fn pen(h: Handle) -> Option<Pen> {
    match h.wrapping_sub(STOCK) {
        6 => Some(Pen { colour: 0xff_ffff, width: 1 }),
        7 => Some(Pen { colour: 0, width: 1 }),
        8 => Some(Pen { colour: NONE, width: 0 }),
        _ if h >= STOCK => None,
        _ => object::<Pen>(h).copied(),
    }
}

fn font(h: Handle) -> Option<Font> {
    match h.wrapping_sub(STOCK) {
        10..=14 | 16 | 17 => Some(Font { face: 1, bold: false }),
        _ if h >= STOCK => None,
        _ => object::<Font>(h).copied(),
    }
}

/// GalaMicroGui, its status as a BOOL.
pub fn gui(what: u32, block: &mut Block, data: *const u8, count: usize) -> bool {
    // SAFETY: the block is ours; the kernel checks what it reads.
    let status = unsafe { nt::gui(what, block, data, count as u32) };
    if status >> 31 != 0 {
        set_error(misc::RtlNtStatusToDosError(status));
    }
    status >> 31 == 0
}

impl Dc {
    fn new(surface: i32, origin: (i32, i32), clip: Rect, memory: bool) -> Self {
        Dc {
            surface,
            origin,
            clip,
            whole: clip,
            pen: STOCK + 7,
            brush: STOCK,
            font: DEFAULT_FONT,
            bitmap: DEFAULT_BITMAP,
            colour: 0,
            background: 0xff_ffff,
            opaque: true,
            memory,
        }
    }

    fn clipped(&self) -> Block {
        let mut b = [0; 18];
        b[0] = self.surface;
        b[1..5].copy_from_slice(&[
            self.clip.left,
            self.clip.top,
            self.clip.right,
            self.clip.bottom,
        ]);
        b
    }

    /// A figure in `r`, with the context's pen and brush.
    fn figure(&self, what: u32, r: Rect, points: &[(i32, i32)]) -> bool {
        // A memory context before its bitmap has one pixel nobody sees.
        if self.surface < 0 || self.clip.is_empty() {
            return true;
        }
        let r = r.moved(self.origin);
        let pen = pen(self.pen).unwrap_or(Pen { colour: NONE, width: 0 });
        let mut b = self.clipped();
        b[5..9].copy_from_slice(&[r.left, r.top, r.right, r.bottom]);
        b[9] = brush(self.brush).unwrap_or(NONE);
        (b[10], b[11]) = (pen.colour, pen.width);
        gui(what, &mut b, points.as_ptr().cast(), points.len())
    }

    pub fn fill(&self, r: Rect, colour: i32) -> bool {
        if self.surface < 0 || self.clip.is_empty() || r.is_empty() || colour == NONE {
            return true;
        }
        let r = r.moved(self.origin).and(&self.clip);
        let mut b = self.clipped();
        b[5..9].copy_from_slice(&[r.left, r.top, r.right, r.bottom]);
        b[9] = colour;
        r.is_empty() || gui(FILL, &mut b, null_mut(), 0)
    }

    pub fn text(&self, (x, y): (i32, i32), text: &[u16], colour: u32, back: i32) -> bool {
        if self.surface < 0 || self.clip.is_empty() || text.is_empty() {
            return true;
        }
        let f = font(self.font).unwrap_or(Font { face: 1, bold: false });
        let mut b = self.clipped();
        b[5..11].copy_from_slice(&[
            x.wrapping_add(self.origin.0),
            y.wrapping_add(self.origin.1),
            f.face as i32,
            f.bold.into(),
            colour as i32,
            back,
        ]);
        gui(TEXT, &mut b, text.as_ptr().cast(), text.len())
    }

    fn face(&self) -> (i32, i32, i32) {
        FACES[font(self.font).map_or(1, |f| f.face)]
    }
}

/// A context for a window's part `clip` of the screen.
pub fn window_dc(origin: (i32, i32), clip: Rect) -> Handle {
    insert(Dc::new(0, origin, clip, false))
}

pub fn screen(origin: (i32, i32), clip: Rect) -> Dc {
    Dc::new(0, origin, clip, false)
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateCompatibleDC(_: Handle) -> Handle {
    insert(Dc::new(-1, (0, 0), Rect::new(0, 0, 1, 1), true))
}

#[unsafe(no_mangle)]
pub extern "system" fn DeleteDC(dc: Handle) -> Bool {
    delete::<Dc>(dc).into()
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateCompatibleBitmap(_: Handle, width: i32, height: i32) -> Handle {
    let mut b = [0; 18];
    (b[0], b[1]) = (width, height);
    if !gui(BITMAP, &mut b, null_mut(), 0) {
        return 0;
    }
    let h = insert(Bitmap { surface: b[0], width, height });
    if h == 0 {
        gui(FREE, &mut b, null_mut(), 0);
    }
    h
}

#[unsafe(no_mangle)]
pub extern "system" fn CreatePen(style: i32, width: i32, colour: u32) -> Handle {
    match style {
        0 | 6 => {}
        5 => return NULL_PEN,
        _ => missing("gdi32.dll!CreatePen: a dashed line"),
    }
    insert(Pen { colour: (colour & 0xff_ffff) as i32, width: width.max(1) })
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateSolidBrush(colour: u32) -> Handle {
    insert(Brush((colour & 0xff_ffff) as i32))
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateHatchBrush(_: i32, colour: u32) -> Handle {
    missing("gdi32.dll!CreateHatchBrush: hatches");
    CreateSolidBrush(colour)
}

/// The largest face that is no higher than what is asked for; dialogs' own
/// is the monitor's, so that a program makes them for its characters.
///
/// # Safety
///
/// `name` is a string or null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateFontA(
    height: i32,
    _width: i32,
    _escapement: i32,
    _orientation: i32,
    weight: i32,
    _italic: u32,
    _underline: u32,
    _strike_out: u32,
    _set: u32,
    _precision: u32,
    _clip: u32,
    _quality: u32,
    _family: u32,
    name: *const u8,
) -> Handle {
    // SAFETY: the caller's string.
    let dialog = unsafe { string::bytes(name) }.starts_with(b"MS Shell Dlg");
    let height = if height == 0 || dialog { 16 } else { height.saturating_abs() };
    let face = FACES.iter().rposition(|f| f.1 <= height).unwrap_or(0);
    insert(Font { face, bold: weight > 500 })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateFontIndirectA(font: *const [i32; 5]) -> Handle {
    // SAFETY: the caller's LOGFONTA.
    unsafe {
        let [height, _, _, _, weight] = font.read_unaligned();
        // LOGFONTA.lfFaceName.
        let name = font.cast::<u8>().add(28);
        CreateFontA(height, 0, 0, 0, weight, 0, 0, 0, 0, 0, 0, 0, 0, name)
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetStockObject(n: i32) -> Handle {
    match n {
        0..=8 | 10..=14 | 16 | 17 => STOCK + n as usize,
        _ => {
            missing("gdi32.dll!GetStockObject: this object");
            0
        }
    }
}

/// (The colour of a deleted object stays in the contexts it is in.)
#[unsafe(no_mangle)]
pub extern "system" fn DeleteObject(h: Handle) -> Bool {
    if h >= STOCK {
        return TRUE;
    }
    if let Some(b) = object::<Bitmap>(h) {
        let mut block = [0; 18];
        block[0] = b.surface;
        gui(FREE, &mut block, null_mut(), 0);
        return delete::<Bitmap>(h).into();
    }
    (delete::<Pen>(h) || delete::<Brush>(h) || delete::<Font>(h)).into()
}

#[unsafe(no_mangle)]
pub extern "system" fn SelectObject(dc: Handle, h: Handle) -> Handle {
    let Some(dc) = object::<Dc>(dc) else { return 0 };
    let old;
    if pen(h).is_some() {
        old = dc.pen;
        dc.pen = h;
    } else if h > 31 && brush(h).is_some() {
        old = dc.brush;
        dc.brush = h;
    } else if font(h).is_some() {
        old = dc.font;
        dc.font = h;
    } else if h == DEFAULT_BITMAP && dc.memory {
        old = dc.bitmap;
        (dc.bitmap, dc.surface, dc.whole) = (h, -1, Rect::new(0, 0, 1, 1));
        dc.clip = dc.whole;
    } else if let Some(b) = object::<Bitmap>(h).filter(|_| dc.memory) {
        old = dc.bitmap;
        (dc.bitmap, dc.surface) = (h, b.surface);
        dc.whole = Rect::new(0, 0, b.width, b.height);
        dc.clip = dc.whole;
    } else {
        return 0;
    }
    old
}

#[unsafe(no_mangle)]
pub extern "system" fn SetBkMode(dc: Handle, mode: i32) -> i32 {
    let Some(dc) = object::<Dc>(dc) else { return 0 };
    let old = 1 + i32::from(dc.opaque);
    dc.opaque = mode == 2;
    old
}

#[unsafe(no_mangle)]
pub extern "system" fn SetTextColor(dc: Handle, colour: u32) -> u32 {
    let Some(dc) = object::<Dc>(dc) else { return CLR_INVALID };
    core::mem::replace(&mut dc.colour, colour & 0xff_ffff)
}

#[unsafe(no_mangle)]
pub extern "system" fn SetMapMode(dc: Handle, mode: i32) -> i32 {
    if mode != 1 {
        missing("gdi32.dll!SetMapMode: another mode than MM_TEXT");
        return 0;
    }
    object::<Dc>(dc).is_some().into()
}

/// The kinds of a region: nothing, a rectangle.
fn region(dc: &Dc) -> i32 {
    if dc.clip.is_empty() { 1 } else { 2 }
}

#[unsafe(no_mangle)]
pub extern "system" fn IntersectClipRect(dc: Handle, l: i32, t: i32, r: i32, b: i32) -> i32 {
    let Some(dc) = object::<Dc>(dc) else { return 0 };
    dc.clip = dc.clip.and(&Rect::new(l, t, r, b).moved(dc.origin));
    region(dc)
}

/// Without a region: no clip but the window's or the bitmap's edges.
#[unsafe(no_mangle)]
pub extern "system" fn SelectClipRgn(dc: Handle, h: Handle) -> i32 {
    let Some(dc) = object::<Dc>(dc) else { return 0 };
    if h != 0 {
        missing("gdi32.dll!SelectClipRgn: a region");
        return 0;
    }
    dc.clip = dc.whole;
    region(dc)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetDeviceCaps(_: Handle, what: i32) -> i32 {
    match what {
        2 | 14 | 38 => 1, // a raster display, one plane, blits
        4 => 169,         // millimetres
        6 => 123,
        8 => user32::SCREEN.right,
        10 => user32::SCREEN.bottom,
        12 => 4, // bits a pixel
        24 => 16,
        88 | 90 => 96, // pixels an inch
        _ => 0,
    }
}

// --- Figures --------------------------------------------------------------------

/// A rectangle's right and bottom edges are not of it; without a pen it
/// is a pixel smaller, as Windows has it.
fn shape(what: u32, dc: Handle, l: i32, t: i32, r: i32, b: i32) -> Bool {
    let Some(dc) = object::<Dc>(dc) else { return fail(ERROR_INVALID_HANDLE) };
    let mut r = Rect::new(l.min(r), t.min(b), l.max(r), t.max(b));
    if pen(dc.pen).is_some_and(|p| p.colour == NONE) {
        (r.right, r.bottom) = (r.right - 1, r.bottom - 1);
    }
    (r.is_empty() || dc.figure(what, r, &[])).into()
}

#[unsafe(no_mangle)]
pub extern "system" fn Rectangle(dc: Handle, l: i32, t: i32, r: i32, b: i32) -> Bool {
    shape(RECTANGLE, dc, l, t, r, b)
}

#[unsafe(no_mangle)]
pub extern "system" fn Ellipse(dc: Handle, l: i32, t: i32, r: i32, b: i32) -> Bool {
    shape(ELLIPSE, dc, l, t, r, b)
}

/// SAFETY: `count` points at `points`.
unsafe fn path(what: u32, dc: Handle, points: *const (i32, i32), count: i32) -> Bool {
    const MOST: usize = 64;
    let Some(dc) = object::<Dc>(dc) else { return fail(ERROR_INVALID_HANDLE) };
    let count = count.max(0) as usize;
    if count < 2 {
        return fail(ERROR_INVALID_PARAMETER);
    }
    if count > MOST {
        missing("gdi32.dll!Polygon: more than 64 points");
        return fail(ERROR_NOT_SUPPORTED);
    }
    let mut moved = [(0, 0); MOST];
    for (n, to) in moved[..count].iter_mut().enumerate() {
        // SAFETY: the caller's points.
        let (x, y) = unsafe { points.add(n).read_unaligned() };
        *to = (x.wrapping_add(dc.origin.0), y.wrapping_add(dc.origin.1));
    }
    dc.figure(what, Rect::default(), &moved[..count]).into()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Polygon(dc: Handle, points: *const (i32, i32), n: i32) -> Bool {
    // SAFETY: the caller's points.
    unsafe { path(POLYGON, dc, points, n) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Polyline(dc: Handle, points: *const (i32, i32), n: i32) -> Bool {
    // SAFETY: the caller's points.
    unsafe { path(LINES, dc, points, n) }
}

/// The colour the pixel got.
#[unsafe(no_mangle)]
pub extern "system" fn SetPixel(h: Handle, x: i32, y: i32, colour: u32) -> u32 {
    if let Some(dc) = object::<Dc>(h) {
        dc.fill(Rect::new(x, y, x + 1, y + 1), (colour & 0xff_ffff) as i32);
    }
    GetPixel(h, x, y)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetPixel(dc: Handle, x: i32, y: i32) -> u32 {
    let Some(dc) = object::<Dc>(dc) else { return CLR_INVALID };
    let mut b = dc.clipped();
    (b[5], b[6]) = (x.wrapping_add(dc.origin.0), y.wrapping_add(dc.origin.1));
    if dc.clip.has((b[5], b[6])) && gui(PIXEL, &mut b, null_mut(), 0) {
        b[0] as u32
    } else {
        CLR_INVALID
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn BitBlt(
    to: Handle,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    from: Handle,
    sx: i32,
    sy: i32,
    operation: u32,
) -> Bool {
    let Some(to) = object::<Dc>(to) else { return fail(ERROR_INVALID_HANDLE) };
    let r = Rect::new(x, y, x.saturating_add(width), y.saturating_add(height));
    match operation {
        0xcc_0020 => {}
        0x42 => return to.fill(r, 0).into(),
        0xff_0062 => return to.fill(r, 0xff_ffff).into(),
        0xf0_0021 => return to.fill(r, brush(to.brush).unwrap_or(NONE)).into(),
        _ => {
            missing("gdi32.dll!BitBlt: another operation than SRCCOPY");
            return fail(ERROR_NOT_SUPPORTED);
        }
    }
    let Some(from) = object::<Dc>(from) else { return fail(ERROR_INVALID_HANDLE) };
    if r.is_empty() || to.surface < 0 || from.surface < 0 || to.clip.is_empty() {
        return TRUE;
    }
    let r = r.moved(to.origin);
    let mut b = to.clipped();
    b[5..12].copy_from_slice(&[
        r.left,
        r.top,
        r.right,
        r.bottom,
        from.surface,
        sx.wrapping_add(from.origin.0),
        sy.wrapping_add(from.origin.1),
    ]);
    gui(BLIT, &mut b, null_mut(), 0).into()
}

// --- Text ------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ExtTextOutW(
    dc: Handle,
    x: i32,
    y: i32,
    options: u32,
    r: *const Rect,
    text: *const u16,
    count: u32,
    advances: *const i32,
) -> Bool {
    let Some(dc) = object::<Dc>(dc) else { return fail(ERROR_INVALID_HANDLE) };
    let mut part = Dc { ..*dc };
    let mut good = true;
    // SAFETY: the caller's rectangle, characters and advances.
    unsafe {
        if !r.is_null() {
            let r = r.read_unaligned();
            if options & 2 != 0 {
                good &= dc.fill(r, dc.background as i32);
            }
            if options & 4 != 0 {
                part.clip = dc.clip.and(&r.moved(dc.origin));
            }
        }
        if text.is_null() || count == 0 {
            return good.into();
        }
        let text = core::slice::from_raw_parts(text, count as usize);
        let back = if dc.opaque { dc.background as i32 } else { NONE };
        if advances.is_null() {
            return (good & part.text((x, y), text, dc.colour, back)).into();
        }
        let mut x = x;
        for (n, c) in text.iter().enumerate() {
            good &= part.text((x, y), core::slice::from_ref(c), dc.colour, back);
            x = x.wrapping_add(advances.add(n).read_unaligned());
        }
    }
    good.into()
}

/// SAFETY: `size` is the caller's SIZE.
unsafe fn extent(dc: Handle, count: usize, size: *mut (i32, i32)) -> Bool {
    let Some(dc) = object::<Dc>(dc) else { return fail(ERROR_INVALID_HANDLE) };
    let (width, height, _) = dc.face();
    // SAFETY: above.
    unsafe { size.write_unaligned((width.saturating_mul(count as i32), height)) };
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetTextExtentPoint32W(
    dc: Handle,
    _text: *const u16,
    count: i32,
    size: *mut (i32, i32),
) -> Bool {
    // SAFETY: the caller's SIZE.
    unsafe { extent(dc, count.max(0) as usize, size) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetTextExtentPoint32A(
    dc: Handle,
    text: *const u8,
    count: i32,
    size: *mut (i32, i32),
) -> Bool {
    // SAFETY: the caller's `count` characters and SIZE.
    unsafe {
        let text = core::slice::from_raw_parts(text, count.max(0) as usize);
        extent(dc, units(text).count(), size)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetTextMetricsA(dc: Handle, out: *mut [i32; 14]) -> Bool {
    let Some(dc) = object::<Dc>(dc) else { return fail(ERROR_INVALID_HANDLE) };
    let (width, height, ascent) = dc.face();
    let bold = font(dc.font).is_some_and(|f| f.bold);
    // The last bytes: the first, last, default and break characters, no
    // style, FF_MODERN with every character as wide.
    let ends = [i32::from_le_bytes([0x20, 0x7e, 0x3f, 0x20]), 0x30 << 24];
    let weight = if bold { 700 } else { 400 };
    // SAFETY: the caller's TEXTMETRICA.
    unsafe {
        let v = [height, ascent, height - ascent, 0, 0, width, width, weight, 0, 96, 96];
        let at = out.cast::<i32>();
        v.iter().chain(&ends).enumerate().for_each(|(n, v)| at.add(n).write_unaligned(*v));
        at.add(13).write_unaligned(0);
    }
    TRUE
}

// --- Printing: there is no printer -------------------------------------------------

#[unsafe(no_mangle)]
pub extern "system" fn StartDocA(_: Handle, _: *const u8) -> i32 {
    fail(ERROR_NOT_SUPPORTED) - 1
}

#[unsafe(no_mangle)]
pub extern "system" fn StartPage(_: Handle) -> i32 {
    fail(ERROR_NOT_SUPPORTED)
}

#[unsafe(no_mangle)]
pub extern "system" fn EndPage(_: Handle) -> i32 {
    fail(ERROR_NOT_SUPPORTED)
}

#[unsafe(no_mangle)]
pub extern "system" fn EndDoc(_: Handle) -> i32 {
    fail(ERROR_NOT_SUPPORTED)
}
