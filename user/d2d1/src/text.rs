//! Text: the glyph runs a DirectWrite layout breaks text into, filled
//! as any other shape is.
//!
//! Direct2D is where a text layout becomes pixels. The layout measures
//! and breaks the text (`dwrite`); `DrawTextLayout` hands it a renderer
//! of this module's, it calls back with one glyph run per stretch of
//! text in one face at one size, and each run is filled here: the face's
//! outlines for the run's glyphs (`IDWriteFontFace::GetGlyphRunOutline`)
//! into a path, moved to the run's baseline origin, and filled with the
//! caller's brush through the target's transform, clip and antialias
//! mode, which is `FillGeometry`'s own path and nothing more. An
//! underline or a strikethrough is a filled rectangle under the same
//! brush.
//!
//! `DrawText` is `DrawTextLayout` over a layout made for the call, from
//! the DirectWrite factory this module asks `dwrite.dll` for the first
//! time one is needed -- loaded then and not before, so that a program
//! that draws no text never loads it.
//!
//! What this does not do is recorded in the ledger: a drawing effect
//! (the brush the call was given is used instead), an inline object,
//! `DrawGlyphRun`'s own antialias and measuring modes beyond the
//! outline, and the glyph run description a layout does not hand over.

use crate::geometry::{Fig, Path, Seg};
use crate::target::{fill_path, target_dpi, transform_of};
use crate::{
    E_INVALIDARG, HResult, Matrix, Obj, Point, RectF, S_OK, VTable, gap, geometry, pt, push,
};
use alloc::vec::Vec;
use core::ffi::c_void;

/// DWRITE_GLYPH_OFFSET.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GlyphOffset {
    advance: f32,
    ascender: f32,
}

/// DWRITE_GLYPH_RUN, as `DrawGlyphRun` and a renderer are given one.
#[repr(C)]
pub struct GlyphRun {
    face: Obj,
    em: f32,
    glyphs: u32,
    indices: *const u16,
    advances: *const f32,
    offsets: *const GlyphOffset,
    sideways: i32,
    bidi: u32,
}

/// DWRITE_UNDERLINE, and DWRITE_STRIKETHROUGH without its run height:
/// the first three fields are the ones a rectangle needs, and they are
/// in the same places in both.
#[repr(C)]
struct Line {
    width: f32,
    thickness: f32,
    offset: f32,
}

/// IDWriteFontFace::GetGlyphRunOutline (slot 14).
type GetOutline = extern "system" fn(
    Obj,
    f32,
    *const u16,
    *const f32,
    *const GlyphOffset,
    u32,
    i32,
    i32,
    *mut c_void,
) -> HResult;

/// IDWriteTextLayout::Draw (slot 58).
type LayoutDraw = extern "system" fn(Obj, *mut c_void, *mut c_void, f32, f32) -> HResult;

/// Method `slot` of a COM object, as a function of type `F`.
///
/// # Safety
/// `this` is a COM object whose vtable has that slot with that type.
unsafe fn method<F: Copy>(this: Obj, slot: usize) -> F {
    // SAFETY: as the caller promises.
    unsafe {
        let vtbl = *this.cast::<*const usize>();
        core::mem::transmute_copy(&*vtbl.add(slot))
    }
}

/// Releases a COM object of someone else's (Release is slot 2).
fn release(o: Obj) {
    if o.is_null() {
        return;
    }
    // SAFETY: a COM object, through the slot IUnknown documents.
    unsafe {
        let rel: extern "system" fn(Obj) -> u32 = method(o, 2);
        rel(o);
    }
}

// ---- The outline sink -----------------------------------------------------

/// An ID2D1SimplifiedGeometrySink that builds a `Path`, moved by the
/// run's baseline origin as the points come: a glyph's outline is in
/// DIPs from its own baseline, and the target's transform is applied
/// where every other shape's is, when the path is filled.
#[repr(C)]
struct Sink {
    vtbl: *const (),
    path: *mut Path,
    dx: f32,
    dy: f32,
    start: Point,
    segs: Vec<Seg>,
    open: bool,
    ok: bool,
}

impl Sink {
    fn at(&self, p: Point) -> Point {
        pt(p.x + self.dx, p.y + self.dy)
    }
}

/// The sink behind a `this` the caller gave back.
///
/// # Safety
/// `this` is one of this module's sinks.
unsafe fn sink<'a>(this: *mut c_void) -> &'a mut Sink {
    // SAFETY: as the caller promises.
    unsafe { &mut *this.cast::<Sink>() }
}

// The sink dwrite calls back into while it turns a laid-out text into
// geometry; `gen-trace` names each wrapper's method from these
// (xtask/src/gentrace.rs). Spelled out one by one rather than by a
// prefix, because these are named for what they do and not for the
// slots they fill. QueryInterface, AddRef and Release name themselves.
// gen-trace fn sink_fill_mode ID2D1SimplifiedGeometrySink::SetFillMode
// gen-trace fn sink_segment_flags ID2D1SimplifiedGeometrySink::SetSegmentFlags
// gen-trace fn sink_begin ID2D1SimplifiedGeometrySink::BeginFigure
// gen-trace fn sink_lines ID2D1SimplifiedGeometrySink::AddLines
// gen-trace fn sink_beziers ID2D1SimplifiedGeometrySink::AddBeziers
// gen-trace fn sink_end ID2D1SimplifiedGeometrySink::EndFigure
// gen-trace fn sink_close ID2D1SimplifiedGeometrySink::Close
static SINK_VTBL: VTable<10> = VTable([
    sink_qi as *const (),
    sink_add_ref as *const (),
    sink_release as *const (),
    traced::sink_fill_mode as *const (),
    traced::sink_segment_flags as *const (),
    traced::sink_begin as *const (),
    traced::sink_lines as *const (),
    traced::sink_beziers as *const (),
    traced::sink_end as *const (),
    traced::sink_close as *const (),
]);

extern "system" fn sink_qi(
    this: *mut c_void,
    _iid: *const c_void,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output.
    unsafe { *out = this };
    S_OK
}

extern "system" fn sink_add_ref(_this: *mut c_void) -> u32 {
    1
}

extern "system" fn sink_release(_this: *mut c_void) -> u32 {
    1
}

extern "system" fn sink_fill_mode(this: *mut c_void, mode: u32) {
    // SAFETY: one of our sinks.
    let s = unsafe { sink(this) };
    // SAFETY: the path the sink was made over.
    unsafe { (*s.path).winding = mode == 1 };
}

extern "system" fn sink_segment_flags(_this: *mut c_void, _flags: u32) {}

extern "system" fn sink_begin(this: *mut c_void, start: Point, _begin: u32) {
    // SAFETY: one of our sinks.
    let s = unsafe { sink(this) };
    s.start = s.at(start);
    s.segs = Vec::new();
    s.open = true;
}

extern "system" fn sink_lines(this: *mut c_void, points: *const Point, count: u32) {
    // SAFETY: one of our sinks.
    let s = unsafe { sink(this) };
    for i in 0..count as usize {
        // SAFETY: the caller's `count` points.
        let p = s.at(unsafe { *points.add(i) });
        if !push(&mut s.segs, Seg::Line(p)) {
            s.ok = false;
            return;
        }
    }
}

extern "system" fn sink_beziers(this: *mut c_void, beziers: *const [Point; 3], count: u32) {
    // SAFETY: one of our sinks.
    let s = unsafe { sink(this) };
    for i in 0..count as usize {
        // SAFETY: the caller's `count` segments.
        let b = unsafe { *beziers.add(i) };
        let seg = Seg::Cubic(s.at(b[0]), s.at(b[1]), s.at(b[2]));
        if !push(&mut s.segs, seg) {
            s.ok = false;
            return;
        }
    }
}

extern "system" fn sink_end(this: *mut c_void, end: u32) {
    // SAFETY: one of our sinks.
    let s = unsafe { sink(this) };
    if !s.open {
        return;
    }
    s.open = false;
    let segs = core::mem::take(&mut s.segs);
    let fig = Fig { start: s.start, segs, closed: end == 1, filled: true };
    // SAFETY: the path the sink was made over.
    if !push(unsafe { &mut (*s.path).figs }, fig) {
        s.ok = false;
    }
}

extern "system" fn sink_close(_this: *mut c_void) -> HResult {
    S_OK
}

// ---- Drawing --------------------------------------------------------------

/// One glyph run, filled at `x`, `y` (its baseline origin).
pub fn glyph_run(this: Obj, x: f32, y: f32, run: *const GlyphRun, brush: Obj) {
    if run.is_null() {
        return;
    }
    // SAFETY: the caller's DWRITE_GLYPH_RUN.
    let r = unsafe { &*run };
    if r.face.is_null() || r.glyphs == 0 {
        return;
    }
    if r.sideways != 0 {
        gap(b"ID2D1RenderTarget::DrawGlyphRun(sideways)", 0);
        return;
    }
    let mut path = Path { figs: Vec::new(), winding: true };
    let mut s = Sink {
        vtbl: SINK_VTBL.0.as_ptr().cast(),
        path: &raw mut path,
        dx: x,
        dy: y,
        start: pt(0.0, 0.0),
        segs: Vec::new(),
        open: false,
        ok: true,
    };
    // SAFETY: an IDWriteFontFace, through the slot the interface
    // documents, with the run's own arrays and a sink of ours.
    let hr = unsafe {
        let outline: GetOutline = method(r.face, 14);
        outline(
            r.face,
            r.em,
            r.indices,
            r.advances,
            r.offsets,
            r.glyphs,
            r.sideways,
            i32::from(r.bidi & 1 != 0),
            (&raw mut s).cast(),
        )
    };
    let ok = s.ok;
    if hr < 0 || !ok {
        gap(b"ID2D1RenderTarget::DrawGlyphRun(no outline)", u64::from(r.glyphs));
        return;
    }
    fill_path(this, Some(path), brush);
}

/// An underline or a strikethrough: a rectangle `thickness` DIPs tall,
/// `offset` below the baseline the call was given.
fn line(this: Obj, x: f32, y: f32, line: *const c_void, brush: Obj) {
    if line.is_null() {
        return;
    }
    // SAFETY: the caller's DWRITE_UNDERLINE or DWRITE_STRIKETHROUGH,
    // whose first three fields are the same.
    let l = unsafe { &*line.cast::<Line>() };
    let top = y + l.offset;
    let r = RectF { left: x, top, right: x + l.width, bottom: top + l.thickness };
    fill_path(this, geometry::rect_path(&r), brush);
}

// ---- The renderer a layout draws into -------------------------------------

/// What `DrawTextLayout` hands the layout: an IDWriteTextRenderer that
/// fills what it is told into one target with one brush. It lives on the
/// stack for the length of the call, so its reference counting counts
/// nothing.
#[repr(C)]
struct Renderer {
    vtbl: *const (),
    target: Obj,
    brush: Obj,
}

/// The renderer behind a `this` the layout gave back.
///
/// # Safety
/// `this` is one of this module's renderers.
unsafe fn renderer<'a>(this: *mut c_void) -> &'a mut Renderer {
    // SAFETY: as the caller promises.
    unsafe { &mut *this.cast::<Renderer>() }
}

// The renderer dwrite draws a laid-out text through. The first three
// methods are IDWritePixelSnapping's, which IDWriteTextRenderer
// inherits, and the four Draw ones are its own.
// gen-trace fn r_snapping IDWritePixelSnapping::IsPixelSnappingDisabled
// gen-trace fn r_transform IDWritePixelSnapping::GetCurrentTransform
// gen-trace fn r_dips IDWritePixelSnapping::GetPixelsPerDip
// gen-trace fn r_glyph_run IDWriteTextRenderer::DrawGlyphRun
// gen-trace fn r_underline IDWriteTextRenderer::DrawUnderline
// gen-trace fn r_strikethrough IDWriteTextRenderer::DrawStrikethrough
// gen-trace fn r_inline IDWriteTextRenderer::DrawInlineObject
static RENDERER_VTBL: VTable<10> = VTable([
    sink_qi as *const (),
    sink_add_ref as *const (),
    sink_release as *const (),
    traced::r_snapping as *const (),
    traced::r_transform as *const (),
    traced::r_dips as *const (),
    traced::r_glyph_run as *const (),
    traced::r_underline as *const (),
    traced::r_strikethrough as *const (),
    traced::r_inline as *const (),
]);

extern "system" fn r_snapping(_this: *mut c_void, _ctx: *mut c_void, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output. Direct2D snaps a baseline to the
    // pixel grid, so snapping is not disabled.
    unsafe { *out = 0 };
    S_OK
}

extern "system" fn r_transform(this: *mut c_void, _ctx: *mut c_void, out: *mut Matrix) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: one of our renderers, and the caller's DWRITE_MATRIX,
    // which holds the same six numbers as D2D1_MATRIX_3X2_F.
    unsafe {
        let r = renderer(this);
        *out = transform_of(r.target);
    }
    S_OK
}

extern "system" fn r_dips(this: *mut c_void, _ctx: *mut c_void, out: *mut f32) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: one of our renderers, and the caller's output.
    unsafe {
        let r = renderer(this);
        *out = target_dpi(r.target).0 / 96.0;
    }
    S_OK
}

extern "system" fn r_glyph_run(
    this: *mut c_void,
    _ctx: *mut c_void,
    x: f32,
    y: f32,
    _mode: u32,
    run: *const GlyphRun,
    _desc: *const c_void,
    effect: *mut c_void,
) -> HResult {
    if !effect.is_null() {
        gap(b"ID2D1RenderTarget::DrawTextLayout(a drawing effect)", 0);
    }
    // SAFETY: one of our renderers.
    let r = unsafe { renderer(this) };
    glyph_run(r.target, x, y, run, r.brush);
    S_OK
}

extern "system" fn r_underline(
    this: *mut c_void,
    _ctx: *mut c_void,
    x: f32,
    y: f32,
    underline: *const c_void,
    _effect: *mut c_void,
) -> HResult {
    // SAFETY: one of our renderers.
    let r = unsafe { renderer(this) };
    line(r.target, x, y, underline, r.brush);
    S_OK
}

extern "system" fn r_strikethrough(
    this: *mut c_void,
    _ctx: *mut c_void,
    x: f32,
    y: f32,
    strikethrough: *const c_void,
    _effect: *mut c_void,
) -> HResult {
    // SAFETY: one of our renderers.
    let r = unsafe { renderer(this) };
    line(r.target, x, y, strikethrough, r.brush);
    S_OK
}

extern "system" fn r_inline(
    _this: *mut c_void,
    _ctx: *mut c_void,
    _x: f32,
    _y: f32,
    _object: *mut c_void,
    _sideways: i32,
    _rtl: i32,
    _effect: *mut c_void,
) -> HResult {
    gap(b"ID2D1RenderTarget::DrawTextLayout(an inline object)", 0);
    S_OK
}

/// DrawTextLayout: the layout's own runs, drawn into `this`.
pub fn draw_layout(this: Obj, origin: Point, layout: Obj, brush: Obj) {
    if layout.is_null() {
        return;
    }
    let mut r = Renderer { vtbl: RENDERER_VTBL.0.as_ptr().cast(), target: this, brush };
    // SAFETY: an IDWriteTextLayout, through the slot the interface
    // documents, with a renderer of ours.
    unsafe {
        let draw: LayoutDraw = method(layout, 58);
        draw(layout, core::ptr::null_mut(), (&raw mut r).cast(), origin.x, origin.y);
    }
}

// ---- DrawText -------------------------------------------------------------

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> usize;
    fn GetProcAddress(module: usize, name: *const u8) -> usize;
}

/// DWriteCreateFactory.
type MakeFactory = extern "system" fn(u32, *const crate::Guid, *mut Obj) -> HResult;
/// IDWriteFactory::CreateTextLayout (18) and
/// CreateGdiCompatibleTextLayout (19).
type MakeLayout = extern "system" fn(Obj, *const u16, u32, Obj, f32, f32, *mut Obj) -> HResult;
type MakeGdiLayout = extern "system" fn(
    Obj,
    *const u16,
    u32,
    Obj,
    f32,
    f32,
    f32,
    *const Matrix,
    i32,
    *mut Obj,
) -> HResult;

/// IDWriteFactory.
const IID_FACTORY: crate::Guid =
    crate::guid(0xb859ee5a, 0xd838, 0x4b5b, [0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48]);

/// The shared DirectWrite factory, made the first time text is drawn
/// from a format rather than from a layout the caller already has, and
/// kept. Null while it has never been needed, which is every program
/// that draws no text: `dwrite.dll` is not loaded until then.
static FACTORY: core::sync::atomic::AtomicPtr<c_void> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

fn factory() -> Obj {
    use core::sync::atomic::Ordering;
    let have = FACTORY.load(Ordering::Acquire);
    if !have.is_null() {
        return have;
    }
    let mut name = [0u16; 11];
    for (i, c) in b"dwrite.dll\0".iter().enumerate() {
        name[i] = u16::from(*c);
    }
    // SAFETY: a NUL-terminated name, a NUL-terminated symbol, and
    // DWriteCreateFactory's own arguments.
    let made = unsafe {
        let module = LoadLibraryW(name.as_ptr());
        if module == 0 {
            return core::ptr::null_mut();
        }
        let p = GetProcAddress(module, c"DWriteCreateFactory".as_ptr().cast());
        if p == 0 {
            return core::ptr::null_mut();
        }
        let make: MakeFactory = core::mem::transmute::<usize, MakeFactory>(p);
        let mut f: Obj = core::ptr::null_mut();
        // DWRITE_FACTORY_TYPE_SHARED.
        if make(0, &IID_FACTORY, &mut f) < 0 { core::ptr::null_mut() } else { f }
    };
    if made.is_null() {
        gap(b"ID2D1RenderTarget::DrawText(no DirectWrite factory)", 0);
        return core::ptr::null_mut();
    }
    match FACTORY.compare_exchange(core::ptr::null_mut(), made, Ordering::AcqRel, Ordering::Acquire)
    {
        Ok(_) => made,
        // Another thread was first; its factory is the one everything
        // else already has, and this one is dropped.
        Err(first) => {
            release(made);
            first
        }
    }
}

/// DrawText: the text laid out into the call's rectangle, then drawn as
/// a layout is. The measuring mode picks the layout: NATURAL the
/// unrounded one, the two GDI modes a GDI-compatible one at the
/// target's own pixels per DIP.
pub fn draw_text(
    this: Obj,
    text: *const u16,
    length: u32,
    format: Obj,
    rect: *const RectF,
    brush: Obj,
    measuring: u32,
) {
    if text.is_null() || format.is_null() || rect.is_null() {
        return;
    }
    // SAFETY: the caller's rectangle.
    let r = unsafe { *rect };
    let factory = factory();
    if factory.is_null() {
        return;
    }
    let (w, h) = (r.right - r.left, r.bottom - r.top);
    let mut layout: Obj = core::ptr::null_mut();
    // SAFETY: the factory's own slots, with the caller's text and
    // format.
    let hr = unsafe {
        if measuring == 0 {
            let make: MakeLayout = method(factory, 18);
            make(factory, text, length, format, w, h, &mut layout)
        } else {
            let make: MakeGdiLayout = method(factory, 19);
            let ppd = target_dpi(this).0 / 96.0;
            make(
                factory,
                text,
                length,
                format,
                w,
                h,
                ppd,
                core::ptr::null(),
                i32::from(measuring == 2),
                &mut layout,
            )
        }
    };
    if hr < 0 || layout.is_null() {
        gap(b"ID2D1RenderTarget::DrawText(no layout)", u64::from(length));
        return;
    }
    draw_layout(this, pt(r.left, r.top), layout, brush);
    release(layout);
}

// ==== generated by `cargo xtask gen-trace`: do not edit ====
/// The wrapper of every vtable slot of this module: each records
/// the first call that reaches its method, and every call at all
/// once `trace_from=` has armed one (`cargo xtask gen-trace`).
pub(crate) mod traced {
    use super::*;
    /// IDWritePixelSnapping::GetPixelsPerDip, traced.
    pub(super) extern "system" fn r_dips(
        this: *mut c_void,
        _ctx: *mut c_void,
        out: *mut f32,
    ) -> HResult {
        crate::traced!(b"IDWritePixelSnapping::GetPixelsPerDip", [this, _ctx, out]);
        let answer = super::r_dips(this, _ctx, out);
        crate::answered_status!(b"IDWritePixelSnapping::GetPixelsPerDip", answer);
        answer
    }
    /// IDWriteTextRenderer::DrawGlyphRun, traced.
    pub(super) extern "system" fn r_glyph_run(
        this: *mut c_void,
        _ctx: *mut c_void,
        x: f32,
        y: f32,
        _mode: u32,
        run: *const GlyphRun,
        _desc: *const c_void,
        effect: *mut c_void,
    ) -> HResult {
        crate::traced!(
            b"IDWriteTextRenderer::DrawGlyphRun",
            [this, _ctx, x, y, _mode, run, _desc, effect]
        );
        let answer = super::r_glyph_run(this, _ctx, x, y, _mode, run, _desc, effect);
        crate::answered_status!(b"IDWriteTextRenderer::DrawGlyphRun", answer);
        answer
    }
    /// IDWriteTextRenderer::DrawInlineObject, traced.
    pub(super) extern "system" fn r_inline(
        _this: *mut c_void,
        _ctx: *mut c_void,
        _x: f32,
        _y: f32,
        _object: *mut c_void,
        _sideways: i32,
        _rtl: i32,
        _effect: *mut c_void,
    ) -> HResult {
        crate::traced!(
            b"IDWriteTextRenderer::DrawInlineObject",
            [_this, _ctx, _x, _y, _object, _sideways, _rtl, _effect]
        );
        let answer = super::r_inline(_this, _ctx, _x, _y, _object, _sideways, _rtl, _effect);
        crate::answered_status!(b"IDWriteTextRenderer::DrawInlineObject", answer);
        answer
    }
    /// IDWritePixelSnapping::IsPixelSnappingDisabled, traced.
    pub(super) extern "system" fn r_snapping(
        _this: *mut c_void,
        _ctx: *mut c_void,
        out: *mut i32,
    ) -> HResult {
        crate::traced!(b"IDWritePixelSnapping::IsPixelSnappingDisabled", [_this, _ctx, out]);
        let answer = super::r_snapping(_this, _ctx, out);
        crate::answered_status!(b"IDWritePixelSnapping::IsPixelSnappingDisabled", answer);
        answer
    }
    /// IDWriteTextRenderer::DrawStrikethrough, traced.
    pub(super) extern "system" fn r_strikethrough(
        this: *mut c_void,
        _ctx: *mut c_void,
        x: f32,
        y: f32,
        strikethrough: *const c_void,
        _effect: *mut c_void,
    ) -> HResult {
        crate::traced!(
            b"IDWriteTextRenderer::DrawStrikethrough",
            [this, _ctx, x, y, strikethrough, _effect]
        );
        let answer = super::r_strikethrough(this, _ctx, x, y, strikethrough, _effect);
        crate::answered_status!(b"IDWriteTextRenderer::DrawStrikethrough", answer);
        answer
    }
    /// IDWritePixelSnapping::GetCurrentTransform, traced.
    pub(super) extern "system" fn r_transform(
        this: *mut c_void,
        _ctx: *mut c_void,
        out: *mut Matrix,
    ) -> HResult {
        crate::traced!(b"IDWritePixelSnapping::GetCurrentTransform", [this, _ctx, out]);
        let answer = super::r_transform(this, _ctx, out);
        crate::answered_status!(b"IDWritePixelSnapping::GetCurrentTransform", answer);
        answer
    }
    /// IDWriteTextRenderer::DrawUnderline, traced.
    pub(super) extern "system" fn r_underline(
        this: *mut c_void,
        _ctx: *mut c_void,
        x: f32,
        y: f32,
        underline: *const c_void,
        _effect: *mut c_void,
    ) -> HResult {
        crate::traced!(
            b"IDWriteTextRenderer::DrawUnderline",
            [this, _ctx, x, y, underline, _effect]
        );
        let answer = super::r_underline(this, _ctx, x, y, underline, _effect);
        crate::answered_status!(b"IDWriteTextRenderer::DrawUnderline", answer);
        answer
    }
    /// ID2D1SimplifiedGeometrySink::BeginFigure, traced.
    pub(super) extern "system" fn sink_begin(this: *mut c_void, start: Point, _begin: u32) {
        crate::traced!(b"ID2D1SimplifiedGeometrySink::BeginFigure", [this, start, _begin]);
        super::sink_begin(this, start, _begin)
    }
    /// ID2D1SimplifiedGeometrySink::AddBeziers, traced.
    pub(super) extern "system" fn sink_beziers(
        this: *mut c_void,
        beziers: *const [Point; 3],
        count: u32,
    ) {
        crate::traced!(b"ID2D1SimplifiedGeometrySink::AddBeziers", [this, beziers, count]);
        super::sink_beziers(this, beziers, count)
    }
    /// ID2D1SimplifiedGeometrySink::Close, traced.
    pub(super) extern "system" fn sink_close(_this: *mut c_void) -> HResult {
        crate::traced!(b"ID2D1SimplifiedGeometrySink::Close", [_this]);
        let answer = super::sink_close(_this);
        crate::answered_status!(b"ID2D1SimplifiedGeometrySink::Close", answer);
        answer
    }
    /// ID2D1SimplifiedGeometrySink::EndFigure, traced.
    pub(super) extern "system" fn sink_end(this: *mut c_void, end: u32) {
        crate::traced!(b"ID2D1SimplifiedGeometrySink::EndFigure", [this, end]);
        super::sink_end(this, end)
    }
    /// ID2D1SimplifiedGeometrySink::SetFillMode, traced.
    pub(super) extern "system" fn sink_fill_mode(this: *mut c_void, mode: u32) {
        crate::traced!(b"ID2D1SimplifiedGeometrySink::SetFillMode", [this, mode]);
        super::sink_fill_mode(this, mode)
    }
    /// ID2D1SimplifiedGeometrySink::AddLines, traced.
    pub(super) extern "system" fn sink_lines(this: *mut c_void, points: *const Point, count: u32) {
        crate::traced!(b"ID2D1SimplifiedGeometrySink::AddLines", [this, points, count]);
        super::sink_lines(this, points, count)
    }
    /// ID2D1SimplifiedGeometrySink::SetSegmentFlags, traced.
    pub(super) extern "system" fn sink_segment_flags(_this: *mut c_void, _flags: u32) {
        crate::traced!(b"ID2D1SimplifiedGeometrySink::SetSegmentFlags", [_this, _flags]);
        super::sink_segment_flags(_this, _flags)
    }
}
