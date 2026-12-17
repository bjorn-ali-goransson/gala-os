//! Geometries: rectangles, rounded rectangles, ellipses and paths
//! (ID2D1PathGeometry, filled through its ID2D1GeometrySink), all kept as
//! `Path`s of figures of lines and cubic Béziers in their own
//! coordinates; the render target flattens them through its transform
//! (`raster`).
//!
//! A path geometry is first empty (its counts and bounds
//! D2DERR_WRONG_STATE), then open while its sink takes figures, then
//! closed by the sink's Close; a call out of that order (a second Open, a
//! segment outside a figure, BeginFigure inside one, Close with a figure
//! open) puts it in error, and Close and the queries answer
//! D2DERR_WRONG_STATE from then on (Wine's test_path_geometry). A closed
//! figure counts one segment more than it was given: the closing line.
//!
//! A geometry group is a geometry over other geometries: it holds a
//! reference to each source and, measured or drawn, lays all their
//! figures into one path under its own fill mode (so two squares one
//! inside the other leave a hole under alternate and a solid square
//! under winding). A group may hold groups, so the sources are walked
//! through a worklist rather than by recursion. A source path geometry
//! whose sink is still open brings the figures built so far, where the
//! path geometry itself would answer D2DERR_WRONG_STATE (measured).

use alloc::vec::Vec;

use crate::raster::{self, Poly};
use crate::{
    ComRef, D2DERR_WRONG_FACTORY, D2DERR_WRONG_STATE, E_INVALIDARG, E_OUTOFMEMORY, Guid, HResult,
    IID_ELLIPSE_GEOMETRY, IID_GEOMETRY, IID_GEOMETRY_GROUP, IID_GEOMETRY_REALIZATION,
    IID_GEOMETRY_SINK, IID_PATH_GEOMETRY, IID_RECTANGLE_GEOMETRY, IID_RESOURCE,
    IID_ROUNDED_RECTANGLE_GEOMETRY, IID_SIMPLIFIED_SINK, Matrix, Obj, Point, RectF, Res, S_OK,
    Spin, VTable, add_ref, gap, give, not_implemented, pt, push, put, query, read, release_object,
    vtable_of,
};

/// The rectangle Direct2D answers for a geometry with nothing to
/// measure: its corners are +inf and its extents +FLT_MAX, not the
/// inverted infinities one would guess (measured).
const NOTHING: RectF =
    RectF { left: f32::INFINITY, top: f32::INFINITY, right: f32::MAX, bottom: f32::MAX };

/// The bounds of the points added to it, `NOTHING` while there are none.
struct Bounds(Option<RectF>);

impl Bounds {
    fn add(&mut self, q: Point) {
        match &mut self.0 {
            None => self.0 = Some(RectF { left: q.x, top: q.y, right: q.x, bottom: q.y }),
            Some(r) => {
                r.left = r.left.min(q.x);
                r.top = r.top.min(q.y);
                r.right = r.right.max(q.x);
                r.bottom = r.bottom.max(q.y);
            }
        }
    }

    fn rect(self) -> RectF {
        self.0.unwrap_or(NOTHING)
    }
}

/// A segment of a figure, ending at its last point.
#[derive(Clone, Copy)]
pub enum Seg {
    Line(Point),
    Cubic(Point, Point, Point),
}

pub struct Fig {
    pub start: Point,
    pub segs: Vec<Seg>,
    pub closed: bool,
    pub filled: bool,
}

/// Figures and their fill rule.
pub struct Path {
    pub figs: Vec<Fig>,
    pub winding: bool,
}

/// The circle's control-point distance for a quarter arc.
const KAPPA: f32 = 0.552_284_8;

fn seg_vec<const N: usize>(s: [Seg; N]) -> Option<Vec<Seg>> {
    let mut v = Vec::new();
    v.try_reserve_exact(N).ok()?;
    v.extend_from_slice(&s);
    Some(v)
}

fn one_fig(f: Fig) -> Option<Path> {
    let mut figs = Vec::new();
    if !push(&mut figs, f) {
        return None;
    }
    Some(Path { figs, winding: false })
}

/// A rectangle, clockwise from its top-left corner.
pub fn rect_path(r: &RectF) -> Option<Path> {
    let segs = seg_vec([
        Seg::Line(pt(r.right, r.top)),
        Seg::Line(pt(r.right, r.bottom)),
        Seg::Line(pt(r.left, r.bottom)),
    ])?;
    one_fig(Fig { start: pt(r.left, r.top), segs, closed: true, filled: true })
}

/// An ellipse as four quarter Béziers.
pub fn ellipse_path(c: Point, rx: f32, ry: f32) -> Option<Path> {
    let (kx, ky) = (rx * KAPPA, ry * KAPPA);
    let segs = seg_vec([
        Seg::Cubic(pt(c.x + kx, c.y - ry), pt(c.x + rx, c.y - ky), pt(c.x + rx, c.y)),
        Seg::Cubic(pt(c.x + rx, c.y + ky), pt(c.x + kx, c.y + ry), pt(c.x, c.y + ry)),
        Seg::Cubic(pt(c.x - kx, c.y + ry), pt(c.x - rx, c.y + ky), pt(c.x - rx, c.y)),
        Seg::Cubic(pt(c.x - rx, c.y - ky), pt(c.x - kx, c.y - ry), pt(c.x, c.y - ry)),
    ])?;
    one_fig(Fig { start: pt(c.x, c.y - ry), segs, closed: true, filled: true })
}

/// A rounded rectangle (radii at most half the sides).
pub fn rounded_path(r: &RectF, rx: f32, ry: f32) -> Option<Path> {
    let w = (r.right - r.left).abs();
    let h = (r.bottom - r.top).abs();
    let rx = rx.abs().min(w / 2.0);
    let ry = ry.abs().min(h / 2.0);
    if rx <= 0.0 || ry <= 0.0 {
        return rect_path(r);
    }
    let (l, t, rt, b) = (r.left, r.top, r.right, r.bottom);
    let (kx, ky) = (rx * (1.0 - KAPPA), ry * (1.0 - KAPPA));
    let segs = seg_vec([
        Seg::Line(pt(rt - rx, t)),
        Seg::Cubic(pt(rt - kx, t), pt(rt, t + ky), pt(rt, t + ry)),
        Seg::Line(pt(rt, b - ry)),
        Seg::Cubic(pt(rt, b - ky), pt(rt - kx, b), pt(rt - rx, b)),
        Seg::Line(pt(l + rx, b)),
        Seg::Cubic(pt(l + kx, b), pt(l, b - ky), pt(l, b - ry)),
        Seg::Line(pt(l, t + ry)),
        Seg::Cubic(pt(l, t + ky), pt(l + kx, t), pt(l + rx, t)),
    ])?;
    one_fig(Fig { start: pt(l + rx, t), segs, closed: true, filled: true })
}

/// A two-point open figure (DrawLine).
pub fn line_path(a: Point, b: Point) -> Option<Path> {
    one_fig(Fig { start: a, segs: seg_vec([Seg::Line(b)])?, closed: false, filled: false })
}

impl Path {
    /// The figures flattened through `m`.
    pub fn flatten(&self, m: &Matrix) -> Option<Vec<Poly>> {
        let mut out = Vec::new();
        for f in &self.figs {
            let mut pts = Vec::new();
            let mut cur = m.apply(f.start);
            if !push(&mut pts, cur) {
                return None;
            }
            for s in &f.segs {
                match *s {
                    Seg::Line(p) => {
                        cur = m.apply(p);
                        if !push(&mut pts, cur) {
                            return None;
                        }
                    }
                    Seg::Cubic(a, b, c) => {
                        let (a, b, c) = (m.apply(a), m.apply(b), m.apply(c));
                        if !raster::flatten_cubic(&mut pts, cur, a, b, c) {
                            return None;
                        }
                        cur = c;
                    }
                }
            }
            if !push(&mut out, Poly { pts, closed: f.closed, filled: f.filled }) {
                return None;
            }
        }
        Some(out)
    }

    /// The filled figures' polygons through `m`.
    pub fn fill_polys(&self, m: &Matrix) -> Option<raster::Polys> {
        let mut out = Vec::new();
        for p in self.flatten(m)? {
            if p.filled && p.pts.len() > 2 && !push(&mut out, p.pts) {
                return None;
            }
        }
        Some(out)
    }

    fn segment_count(&self) -> u32 {
        self.figs.iter().map(|f| f.segs.len() as u32 + u32::from(f.closed)).sum()
    }

    /// GetBounds: the bounds of the filled figures' points through `m`
    /// (curves as flattened). A hollow figure is not in them -- a fill
    /// does not draw it -- so a path of nothing but hollow figures has
    /// no bounds at all (measured; `GetWidenedBounds` keeps them).
    fn fill_bounds(&self, m: &Matrix) -> Option<RectF> {
        let mut b = Bounds(None);
        for p in self.flatten(m)? {
            if p.filled {
                for q in p.pts {
                    b.add(q);
                }
            }
        }
        Some(b.rect())
    }

    /// GetWidenedBounds: the bounds of the outline a stroke `width` wide
    /// in `style` covers, hollow figures included (a stroke draws them).
    /// The widening is done in the geometry's own coordinates and `m`
    /// applied to the outline afterwards, as Direct2D does it, so a
    /// transform that scales the axes differently is not the same as
    /// widening what it already scaled (measured). A width of zero asks
    /// for the points alone, and a figure of one point has no outline at
    /// all although stroking it draws its cap.
    fn widened_bounds(&self, width: f32, style: &raster::StrokeStyle, m: &Matrix) -> Option<RectF> {
        let mut b = Bounds(None);
        let width = width.abs();
        if width == 0.0 {
            for p in self.flatten(m)? {
                for q in p.pts {
                    b.add(q);
                }
            }
            return Some(b.rect());
        }
        let mut figs = Vec::new();
        for p in self.flatten(&Matrix::IDENTITY)? {
            let two = p.pts.first().is_some_and(|f| p.pts.iter().any(|q| q != f));
            if two && !push(&mut figs, p) {
                return None;
            }
        }
        for poly in raster::stroke(&figs, width, style)? {
            for q in poly {
                b.add(m.apply(q));
            }
        }
        Some(b.rect())
    }

    /// Whether `p` is inside the filled figures through `m`.
    fn contains(&self, p: Point, m: &Matrix) -> Option<bool> {
        Some(contains_point(&self.fill_polys(m)?, p, self.winding))
    }
}

/// The fill rule at point `p` over `polys`.
pub fn contains_point(polys: &[Vec<Point>], p: Point, winding: bool) -> bool {
    let mut w = 0;
    for poly in polys {
        for i in 0..poly.len() {
            let (a, b) = (poly[i], poly[(i + 1) % poly.len()]);
            if (a.y <= p.y) != (b.y <= p.y) {
                let x = a.x + (p.y - a.y) * (b.x - a.x) / (b.y - a.y);
                if x > p.x {
                    w += if b.y > a.y { 1 } else { -1 };
                }
            }
        }
    }
    if winding { w != 0 } else { w & 1 != 0 }
}

/// A copy of a path (fallibly: a path is figures of segments, each in
/// its own allocation).
pub fn copy_path(p: &Path) -> Option<Path> {
    let mut figs = Vec::new();
    figs.try_reserve_exact(p.figs.len()).ok()?;
    for f in &p.figs {
        let mut segs = Vec::new();
        segs.try_reserve_exact(f.segs.len()).ok()?;
        segs.extend_from_slice(&f.segs);
        figs.push(Fig { start: f.start, segs, closed: f.closed, filled: f.filled });
    }
    Some(Path { figs, winding: p.winding })
}

// ---- The geometry objects -------------------------------------------------

/// What a geometry object is.
pub enum Shape {
    Rect(RectF),
    Rounded(RectF, f32, f32),
    Ellipse(Point, f32, f32),
    Path(Spin<PathState>),
    Group(Group),
}

/// D2D1_FILL_MODE: the winding rule, the one past which a fill mode is
/// out of range.
const FILL_WINDING: u32 = 1;

/// A geometry group: the fill mode it was made with (handed back as
/// given) and a reference to each source geometry, released when the
/// group is. A source outliving its own caller's reference is why the
/// group holds `ComRef`s and not bare pointers.
pub struct Group {
    mode: u32,
    sources: Vec<ComRef>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum PathPhase {
    Empty,
    Open,
    Closed,
    Error,
}

pub struct PathState {
    pub phase: PathPhase,
    pub path: Path,
    /// A figure begun and not yet ended (in the sink).
    pub in_figure: bool,
    pub bad_flags: bool,
}

#[repr(C)]
pub struct Geometry {
    res: Res,
    pub shape: Shape,
}

/// The ID2D1Geometry methods every shape shares (slots 3 to 16).
// The interfaces this module's vtable slots belong to: `cargo xtask
// gen-trace` names each wrapper's method from them (xtask/src/gentrace.rs).
// gen-trace prefix geo_ ID2D1Geometry
// gen-trace prefix rect_ ID2D1RectangleGeometry
// gen-trace prefix rounded_ ID2D1RoundedRectangleGeometry
// gen-trace prefix ellipse_ ID2D1EllipseGeometry
// gen-trace prefix path_ ID2D1PathGeometry
// gen-trace prefix group_ ID2D1GeometryGroup
// gen-trace prefix sink_ ID2D1GeometrySink
// gen-trace prefix realization_ ID2D1GeometryRealization
macro_rules! geometry_slots {
    () => {
        [
            geo_query as *const (),
            add_ref as *const (),
            geo_release as *const (),
            crate::traced::get_factory as *const (),
            traced::geo_GetBounds as *const (),
            traced::geo_GetWidenedBounds as *const (),
            traced::geo_StrokeContainsPoint as *const (),
            traced::geo_FillContainsPoint as *const (),
            traced::geo_CompareWithGeometry as *const (),
            traced::geo_Simplify as *const (),
            traced::geo_Tessellate as *const (),
            traced::geo_CombineWithGeometry as *const (),
            traced::geo_Outline as *const (),
            traced::geo_ComputeArea as *const (),
            traced::geo_ComputeLength as *const (),
            traced::geo_ComputePointAtLength as *const (),
            traced::geo_Widen as *const (),
        ]
    };
}

const fn with_slots<const N: usize>(extra: [*const (); N]) -> [*const (); 21] {
    let base = geometry_slots!();
    let mut out = [core::ptr::null::<()>(); 21];
    let mut i = 0;
    while i < 17 {
        out[i] = base[i];
        i += 1;
    }
    let mut j = 0;
    while j < N {
        out[17 + j] = extra[j];
        j += 1;
    }
    out
}

static RECT_VTBL: VTable<21> = VTable(with_slots([traced::rect_GetRect as *const ()]));
static ROUNDED_VTBL: VTable<21> = VTable(with_slots([traced::rounded_GetRoundedRect as *const ()]));
static ELLIPSE_VTBL: VTable<21> = VTable(with_slots([traced::ellipse_GetEllipse as *const ()]));
static PATH_VTBL: VTable<21> = VTable(with_slots([
    traced::path_Open as *const (),
    traced::path_Stream as *const (),
    traced::path_GetSegmentCount as *const (),
    traced::path_GetFigureCount as *const (),
]));
static GROUP_VTBL: VTable<21> = VTable(with_slots([
    traced::group_GetFillMode as *const (),
    traced::group_GetSourceGeometryCount as *const (),
    traced::group_GetSourceGeometries as *const (),
]));

/// Whether `o` is one of this DLL's geometries.
pub fn is_geometry(o: Obj) -> bool {
    let v = vtable_of(o);
    [
        RECT_VTBL.addr(),
        ROUNDED_VTBL.addr(),
        ELLIPSE_VTBL.addr(),
        PATH_VTBL.addr(),
        GROUP_VTBL.addr(),
    ]
    .contains(&v)
}

fn geo<'a>(this: Obj) -> &'a Geometry {
    // SAFETY: one of our geometries.
    unsafe { &*(this as *const Geometry) }
}

/// A new geometry for the factory's Create* method.
pub fn create(factory: Obj, shape: Shape, out: *mut Obj) -> HResult {
    if out.is_null() {
        return crate::E_POINTER;
    }
    let vtbl = match shape {
        Shape::Rect(_) => RECT_VTBL.addr(),
        Shape::Rounded(..) => ROUNDED_VTBL.addr(),
        Shape::Ellipse(..) => ELLIPSE_VTBL.addr(),
        Shape::Path(_) => PATH_VTBL.addr(),
        Shape::Group(_) => GROUP_VTBL.addr(),
    };
    give(out, Geometry { res: Res::new(vtbl, factory), shape })
}

/// The factory a geometry of this DLL was made by (what the sources of
/// a geometry group are checked against).
pub fn factory_of(o: Obj) -> Obj {
    geo(o).res.factory.0
}

/// ID2D1Factory::CreateGeometryGroup: a geometry over `count` sources,
/// a reference taken to each.
///
/// A fill mode past winding is E_INVALIDARG and a source another
/// factory made is D2DERR_WRONG_FACTORY, neither leaving an object
/// (measured). A null array with a non-zero count, and a source that is
/// not a geometry of this DLL, fault on Windows; here they are refused
/// and recorded, so a program that hands one over leaves a gap row
/// rather than a crash.
pub fn create_group(
    factory: Obj,
    mode: u32,
    geometries: *const Obj,
    count: u32,
    out: *mut Obj,
) -> HResult {
    put(out, core::ptr::null_mut());
    if out.is_null() {
        return crate::E_POINTER;
    }
    if mode > FILL_WINDING {
        return E_INVALIDARG;
    }
    let mut sources = Vec::new();
    if count > 0 {
        if geometries.is_null() {
            gap(b"ID2D1Factory::CreateGeometryGroup(no array)", u64::from(count));
            return E_INVALIDARG;
        }
        if sources.try_reserve_exact(count as usize).is_err() {
            return E_OUTOFMEMORY;
        }
        for i in 0..count as usize {
            // SAFETY: the caller's array of `count` geometries.
            let src = unsafe { *geometries.add(i) };
            if !is_geometry(src) {
                gap(b"ID2D1Factory::CreateGeometryGroup(source not our geometry)", i as u64);
                return D2DERR_WRONG_FACTORY;
            }
            if factory_of(src) != factory {
                return D2DERR_WRONG_FACTORY;
            }
            sources.push(ComRef::new(src));
        }
    }
    create(factory, Shape::Group(Group { mode, sources }), out)
}

pub fn new_path_shape() -> Shape {
    Shape::Path(Spin::new(PathState {
        phase: PathPhase::Empty,
        path: Path { figs: Vec::new(), winding: false },
        in_figure: false,
        bad_flags: false,
    }))
}

/// Runs `f` on the geometry's path: a shape's own (built on the spot),
/// a path geometry's when it is closed (else D2DERR_WRONG_STATE).
pub fn with_path<R>(o: Obj, f: impl FnOnce(&Path) -> R) -> Result<R, HResult> {
    let g = geo(o);
    let built = match &g.shape {
        Shape::Rect(r) => rect_path(r),
        Shape::Rounded(r, rx, ry) => rounded_path(r, *rx, *ry),
        Shape::Ellipse(c, rx, ry) => ellipse_path(*c, *rx, *ry),
        Shape::Path(s) => {
            return s.with(|st| {
                if st.phase == PathPhase::Closed {
                    Ok(f(&st.path))
                } else {
                    Err(D2DERR_WRONG_STATE)
                }
            });
        }
        Shape::Group(g) => return group_path(g).map(|p| f(&p)),
    };
    built.map(|p| f(&p)).ok_or(E_OUTOFMEMORY)
}

/// A group's sources as one path, under the group's own fill mode.
///
/// The sources are walked through a worklist, so a group of groups of
/// groups costs no stack; the graph cannot have a cycle, since a
/// group's sources all existed before it did.
fn group_path(g: &Group) -> Result<Path, HResult> {
    let mut figs: Vec<Fig> = Vec::new();
    let mut todo: Vec<Obj> = Vec::new();
    push_sources(&mut todo, g)?;
    while let Some(o) = todo.pop() {
        match &geo(o).shape {
            Shape::Group(inner) => push_sources(&mut todo, inner)?,
            Shape::Rect(r) => append_figs(&mut figs, &rect_path(r).ok_or(E_OUTOFMEMORY)?)?,
            Shape::Rounded(r, rx, ry) => {
                append_figs(&mut figs, &rounded_path(r, *rx, *ry).ok_or(E_OUTOFMEMORY)?)?
            }
            Shape::Ellipse(c, rx, ry) => {
                append_figs(&mut figs, &ellipse_path(*c, *rx, *ry).ok_or(E_OUTOFMEMORY)?)?
            }
            // Whatever phase the source is in: a sink still open brings
            // the figures built so far, and an empty one brings none.
            Shape::Path(s) => s.with(|st| append_figs(&mut figs, &st.path))?,
        }
    }
    Ok(Path { figs, winding: g.mode == FILL_WINDING })
}

/// `g`'s sources on the worklist, the last first so the first comes off
/// first (the order the figures are laid in).
fn push_sources(todo: &mut Vec<Obj>, g: &Group) -> Result<(), HResult> {
    todo.try_reserve(g.sources.len()).map_err(|_| E_OUTOFMEMORY)?;
    for s in g.sources.iter().rev() {
        todo.push(s.0);
    }
    Ok(())
}

/// `p`'s figures appended to `figs` (fallibly: each figure's segments
/// are an allocation of their own).
fn append_figs(figs: &mut Vec<Fig>, p: &Path) -> Result<(), HResult> {
    figs.try_reserve(p.figs.len()).map_err(|_| E_OUTOFMEMORY)?;
    for fg in &p.figs {
        let mut segs = Vec::new();
        segs.try_reserve_exact(fg.segs.len()).map_err(|_| E_OUTOFMEMORY)?;
        segs.extend_from_slice(&fg.segs);
        figs.push(Fig { start: fg.start, segs, closed: fg.closed, filled: fg.filled });
    }
    Ok(())
}

fn group<'a>(this: Obj) -> Option<&'a Group> {
    match &geo(this).shape {
        Shape::Group(g) => Some(g),
        _ => None,
    }
}

extern "system" fn group_GetFillMode(this: Obj) -> u32 {
    group(this).map_or(0, |g| g.mode)
}

extern "system" fn group_GetSourceGeometryCount(this: Obj) -> u32 {
    group(this).map_or(0, |g| g.sources.len() as u32)
}

/// ID2D1GeometryGroup::GetSourceGeometries: `count` slots filled, each
/// source handed out with a reference added; the slots past the sources
/// are zeroed, and a count of 0 touches nothing (measured).
extern "system" fn group_GetSourceGeometries(this: Obj, out: *mut Obj, count: u32) {
    let Some(g) = group(this) else { return };
    if out.is_null() {
        return;
    }
    for i in 0..count as usize {
        let src = g.sources.get(i).map_or(core::ptr::null_mut(), |s| {
            add_ref(s.0);
            s.0
        });
        // SAFETY: the caller's array of `count` slots.
        unsafe { put(out.add(i), src) };
    }
}

extern "system" fn geo_query(this: Obj, riid: *const Guid, out: *mut Obj) -> HResult {
    let own = match &geo(this).shape {
        Shape::Rect(_) => IID_RECTANGLE_GEOMETRY,
        Shape::Rounded(..) => IID_ROUNDED_RECTANGLE_GEOMETRY,
        Shape::Ellipse(..) => IID_ELLIPSE_GEOMETRY,
        Shape::Path(_) => IID_PATH_GEOMETRY,
        Shape::Group(_) => IID_GEOMETRY_GROUP,
    };
    query(this, b"ID2D1Geometry", &[IID_RESOURCE, IID_GEOMETRY, own], riid, out)
}

extern "system" fn geo_release(this: Obj) -> u32 {
    release_object::<Geometry>(this)
}

fn matrix_or_identity(m: *const Matrix) -> Matrix {
    read(m).unwrap_or(Matrix::IDENTITY)
}

extern "system" fn geo_GetBounds(this: Obj, m: *const Matrix, out: *mut RectF) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let m = matrix_or_identity(m);
    match with_path(this, |p| p.fill_bounds(&m)) {
        Ok(Some(r)) => {
            put(out, r);
            S_OK
        }
        Ok(None) => E_OUTOFMEMORY,
        Err(e) => e,
    }
}

extern "system" fn geo_GetWidenedBounds(
    this: Obj,
    width: f32,
    style: Obj,
    m: *const Matrix,
    _tolerance: f32,
    out: *mut RectF,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let m = matrix_or_identity(m);
    let st = crate::factory::stroke_style_of(style);
    match with_path(this, |p| p.widened_bounds(width, &st, &m)) {
        Ok(Some(r)) => {
            put(out, r);
            S_OK
        }
        Ok(None) => E_OUTOFMEMORY,
        Err(e) => e,
    }
}

extern "system" fn geo_StrokeContainsPoint(
    this: Obj,
    p: Point,
    width: f32,
    style: Obj,
    m: *const Matrix,
    _tolerance: f32,
    out: *mut i32,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let m = matrix_or_identity(m);
    let st = crate::factory::stroke_style_of(style);
    let r = with_path(this, |path| {
        let figs = path.flatten(&m)?;
        let polys = raster::stroke(&figs, width * m.max_scale(), &st)?;
        Some(contains_point(&polys, p, true))
    });
    match r {
        Ok(Some(c)) => {
            put(out, i32::from(c));
            S_OK
        }
        Ok(None) => E_OUTOFMEMORY,
        Err(e) => e,
    }
}

extern "system" fn geo_FillContainsPoint(
    this: Obj,
    p: Point,
    m: *const Matrix,
    _tolerance: f32,
    out: *mut i32,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let m = matrix_or_identity(m);
    match with_path(this, |path| path.contains(p, &m)) {
        Ok(Some(c)) => {
            put(out, i32::from(c));
            S_OK
        }
        Ok(None) => E_OUTOFMEMORY,
        Err(e) => e,
    }
}

extern "system" fn geo_CompareWithGeometry(
    _this: Obj,
    _other: Obj,
    _m: *const Matrix,
    _tolerance: f32,
    _out: *mut u32,
) -> HResult {
    not_implemented(b"ID2D1Geometry::CompareWithGeometry")
}

extern "system" fn geo_Simplify(
    _this: Obj,
    _option: u32,
    _m: *const Matrix,
    _tolerance: f32,
    _sink: Obj,
) -> HResult {
    not_implemented(b"ID2D1Geometry::Simplify")
}

extern "system" fn geo_Tessellate(
    _this: Obj,
    _m: *const Matrix,
    _tolerance: f32,
    _sink: Obj,
) -> HResult {
    not_implemented(b"ID2D1Geometry::Tessellate")
}

/// A shape's kind as a ledger detail: which shapes a program wants
/// combined decides what a combination would have to do, and two
/// rectangles are not two paths.
fn kind_code(shape: &Shape) -> u64 {
    match shape {
        Shape::Rect(_) => 1,
        Shape::Rounded(..) => 2,
        Shape::Ellipse(..) => 3,
        Shape::Path(_) => 4,
        Shape::Group(_) => 5,
    }
}

/// A simplified geometry sink's slots (ID2D1SimplifiedGeometrySink).
const SINK_SET_FILL_MODE: usize = 3;
const SINK_BEGIN_FIGURE: usize = 5;
const SINK_ADD_LINES: usize = 6;
const SINK_END_FIGURE: usize = 8;

/// Writes closed figures to someone else's sink: the result of a
/// combination, which the caller opened a path geometry for.
fn to_sink(sink: Obj, c: &crate::combine::Combined) {
    // SAFETY: the caller's sink, whose vtable has these slots (every
    // geometry sink is a simplified one).
    unsafe {
        let fill: extern "system" fn(Obj, u32) = slot(sink, SINK_SET_FILL_MODE);
        fill(sink, u32::from(c.winding));
        let begin: extern "system" fn(Obj, Point, u32) = slot(sink, SINK_BEGIN_FIGURE);
        let lines: extern "system" fn(Obj, *const Point, u32) = slot(sink, SINK_ADD_LINES);
        let end: extern "system" fn(Obj, u32) = slot(sink, SINK_END_FIGURE);
        for poly in &c.polys {
            if poly.len() < 3 {
                continue;
            }
            begin(sink, poly[0], 0); // filled
            lines(sink, poly[1..].as_ptr(), (poly.len() - 1) as u32);
            end(sink, 1); // closed
        }
    }
}

/// A method of an object someone else owns.
///
/// # Safety
/// `o` points at an object whose vtable has `i` with this signature.
unsafe fn slot<F>(o: Obj, i: usize) -> F {
    // SAFETY: the caller's object and slot; a vtable pointer first, and
    // function pointers after it.
    unsafe {
        let vtbl = *(o as *const *const *const ());
        core::mem::transmute_copy(&*vtbl.add(i))
    }
}

extern "system" fn geo_CombineWithGeometry(
    this: Obj,
    other: Obj,
    mode: u32,
    m: *const Matrix,
    _tolerance: f32,
    sink: Obj,
) -> HResult {
    // The row says which combination of which shapes (detail: the mode
    // in the low byte -- union 0, intersect 1, xor 2, exclude 3 -- then
    // this geometry's kind and the other's): a row that says only that
    // the method is missing does not say what the program wanted, and
    // Excel stops on it.
    if mode > crate::combine::EXCLUDE {
        return E_INVALIDARG;
    }
    let m = matrix_or_identity(m);
    let done = with_path(this, |a| with_path(other, |b| crate::combine::combine(a, b, &m, mode)));
    match done {
        Ok(Ok(Some(c))) => {
            to_sink(sink, &c);
            S_OK
        }
        // Two boundaries whose crossings could not be chained into
        // closed figures, or no memory for them: the row says which
        // combination of which shapes it was (the mode in the low byte
        // -- union 0, intersect 1, xor 2, exclude 3 -- then this
        // geometry's kind and the other's), so a program that stops
        // here says what it wanted.
        Ok(Ok(None)) => {
            let detail = u64::from(mode)
                | (kind_code(&geo(this).shape) << 8)
                | (kind_code(&geo(other).shape) << 16);
            crate::record_kind(
                b"ID2D1Geometry::CombineWithGeometry(not chained)",
                crate::LEDGER_NOT_IMPLEMENTED,
                detail,
            );
            crate::E_NOTIMPL
        }
        Ok(Err(e)) | Err(e) => e,
    }
}

extern "system" fn geo_Outline(
    _this: Obj,
    _m: *const Matrix,
    _tolerance: f32,
    _sink: Obj,
) -> HResult {
    not_implemented(b"ID2D1Geometry::Outline")
}

/// An edge of a flattened figure for the area sweep: its x over
/// `[lo, hi]` as `x0 + slope * (y - y0)`, and which way it is wound.
struct Edge {
    lo: f32,
    hi: f32,
    x0: f32,
    y0: f32,
    slope: f32,
    dir: i32,
}

impl Edge {
    fn x_at(&self, y: f32) -> f32 {
        self.x0 + (y - self.y0) * self.slope
    }
}

/// The area a fill of `polys` would cover under the fill rule.
///
/// Summing the figures' own areas is not it: the rule decides which
/// crossings cancel. Two squares one inside the other leave a hole
/// under alternate, and under winding too when they are wound against
/// each other; a figure that crosses itself counts each lobe once (all
/// measured). So the plane is cut into slabs at every vertex and at
/// every crossing of two edges, which leaves the edges of a slab in
/// one left-to-right order throughout it; in each slab the winding
/// number is carried across the edges in that order and every gap the
/// rule calls inside is added as a trapezoid. That is exact for
/// straight edges, which is what a flattened figure has. It costs the
/// edges squared, and their cube when they all cross each other:
/// ComputeArea is a measurement a program asks for, not a step of
/// drawing (which `raster` does by scanline).
fn filled_area(polys: &[Vec<Point>], winding: bool) -> Option<f32> {
    let mut edges: Vec<Edge> = Vec::new();
    for poly in polys {
        edges.try_reserve(poly.len()).ok()?;
        for i in 0..poly.len() {
            let (a, b) = (poly[i], poly[(i + 1) % poly.len()]);
            if a.y == b.y {
                continue; // a horizontal edge crosses no slab
            }
            edges.push(Edge {
                lo: a.y.min(b.y),
                hi: a.y.max(b.y),
                x0: a.x,
                y0: a.y,
                slope: (b.x - a.x) / (b.y - a.y),
                dir: if b.y > a.y { 1 } else { -1 },
            });
        }
    }

    // Where a slab ends: every edge's ends, and every y two edges meet
    // at between them (where the left-to-right order would change).
    let mut ys: Vec<f32> = Vec::new();
    ys.try_reserve(edges.len() * 2).ok()?;
    for e in &edges {
        ys.push(e.lo);
        ys.push(e.hi);
    }
    for i in 0..edges.len() {
        for j in i + 1..edges.len() {
            let (a, b) = (&edges[i], &edges[j]);
            let (lo, hi) = (a.lo.max(b.lo), a.hi.min(b.hi));
            if lo >= hi || a.slope == b.slope {
                continue;
            }
            let y = (b.x_at(0.0) - a.x_at(0.0)) / (a.slope - b.slope);
            if y > lo && y < hi && !push(&mut ys, y) {
                return None;
            }
        }
    }
    ys.sort_unstable_by(f32::total_cmp);

    // Each slab's edges by x: their x where it begins and where it
    // ends, and their winding.
    let mut cut: Vec<(f32, f32, f32, i32)> = Vec::new();
    cut.try_reserve(edges.len()).ok()?;
    let mut total = 0.0;
    for ends in ys.windows(2) {
        let (y0, y1) = (ends[0], ends[1]);
        if y1 <= y0 {
            continue;
        }
        let mid = y0 + (y1 - y0) / 2.0;
        cut.clear();
        for e in &edges {
            if e.lo <= y0 && e.hi >= y1 {
                cut.push((e.x_at(mid), e.x_at(y0), e.x_at(y1), e.dir));
            }
        }
        cut.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
        let mut wind = 0;
        for k in 0..cut.len().saturating_sub(1) {
            wind += cut[k].3;
            let inside = if winding { wind != 0 } else { wind & 1 != 0 };
            if inside {
                let top = cut[k + 1].1 - cut[k].1;
                let bottom = cut[k + 1].2 - cut[k].2;
                total += (top + bottom) / 2.0 * (y1 - y0);
            }
        }
    }
    Some(total)
}

/// ComputeArea: the area a fill of the figures would cover, under the
/// geometry's own fill mode (`filled_area`).
extern "system" fn geo_ComputeArea(
    this: Obj,
    m: *const Matrix,
    _tolerance: f32,
    out: *mut f32,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let m = matrix_or_identity(m);
    let r = with_path(this, |path| {
        let polys = path.fill_polys(&m)?;
        filled_area(&polys, path.winding)
    });
    match r {
        Ok(Some(a)) => {
            put(out, a);
            S_OK
        }
        Ok(None) => E_OUTOFMEMORY,
        Err(e) => e,
    }
}

/// ComputeLength: the figures' lengths, closing lines included.
extern "system" fn geo_ComputeLength(
    this: Obj,
    m: *const Matrix,
    _tolerance: f32,
    out: *mut f32,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let m = matrix_or_identity(m);
    let r = with_path(this, |path| {
        let figs = path.flatten(&m)?;
        let mut total = 0.0;
        for f in &figs {
            let n = f.pts.len();
            let segs = if f.closed { n } else { n.saturating_sub(1) };
            for i in 0..segs {
                let (a, b) = (f.pts[i], f.pts[(i + 1) % n]);
                total += libm::sqrtf((b.x - a.x) * (b.x - a.x) + (b.y - a.y) * (b.y - a.y));
            }
        }
        Some(total)
    });
    match r {
        Ok(Some(l)) => {
            put(out, l);
            S_OK
        }
        Ok(None) => E_OUTOFMEMORY,
        Err(e) => e,
    }
}

extern "system" fn geo_ComputePointAtLength(
    _this: Obj,
    _length: f32,
    _m: *const Matrix,
    _tolerance: f32,
    _point: *mut Point,
    _tangent: *mut Point,
) -> HResult {
    not_implemented(b"ID2D1Geometry::ComputePointAtLength")
}

extern "system" fn geo_Widen(
    _this: Obj,
    _width: f32,
    _style: Obj,
    _m: *const Matrix,
    _tolerance: f32,
    _sink: Obj,
) -> HResult {
    not_implemented(b"ID2D1Geometry::Widen")
}

extern "system" fn rect_GetRect(this: Obj, out: *mut RectF) {
    if let Shape::Rect(r) = &geo(this).shape {
        put(out, *r);
    }
}

/// D2D1_ROUNDED_RECT.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RoundedRect {
    pub rect: RectF,
    pub rx: f32,
    pub ry: f32,
}

/// D2D1_ELLIPSE.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ellipse {
    pub center: Point,
    pub rx: f32,
    pub ry: f32,
}

extern "system" fn rounded_GetRoundedRect(this: Obj, out: *mut RoundedRect) {
    if let Shape::Rounded(rect, rx, ry) = &geo(this).shape {
        put(out, RoundedRect { rect: *rect, rx: *rx, ry: *ry });
    }
}

extern "system" fn ellipse_GetEllipse(this: Obj, out: *mut Ellipse) {
    if let Shape::Ellipse(center, rx, ry) = &geo(this).shape {
        put(out, Ellipse { center: *center, rx: *rx, ry: *ry });
    }
}

fn path_state<R>(this: Obj, f: impl FnOnce(&mut PathState) -> R) -> Option<R> {
    match &geo(this).shape {
        Shape::Path(s) => Some(s.with(f)),
        _ => None,
    }
}

/// Open: the sink, once (a second Open, or one after Close,
/// D2DERR_WRONG_STATE).
extern "system" fn path_Open(this: Obj, out: *mut Obj) -> HResult {
    if out.is_null() {
        return crate::E_POINTER;
    }
    let ok = path_state(this, |s| {
        if s.phase == PathPhase::Empty {
            s.phase = PathPhase::Open;
            true
        } else {
            false
        }
    });
    if ok != Some(true) {
        put(out, core::ptr::null_mut());
        return D2DERR_WRONG_STATE;
    }
    add_ref(this);
    let r = give(out, Sink { hdr: crate::Header::new(SINK_VTBL.addr()), path: this });
    if r != S_OK {
        release_object::<Geometry>(this);
    }
    r
}

extern "system" fn path_Stream(_this: Obj, _sink: Obj) -> HResult {
    not_implemented(b"ID2D1PathGeometry::Stream")
}

fn closed_count(this: Obj, out: *mut u32, f: impl FnOnce(&Path) -> u32) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let r =
        path_state(this, |s| if s.phase == PathPhase::Closed { Some(f(&s.path)) } else { None });
    match r.flatten() {
        Some(n) => {
            put(out, n);
            S_OK
        }
        None => D2DERR_WRONG_STATE,
    }
}

extern "system" fn path_GetSegmentCount(this: Obj, out: *mut u32) -> HResult {
    closed_count(this, out, |p| p.segment_count())
}

extern "system" fn path_GetFigureCount(this: Obj, out: *mut u32) -> HResult {
    closed_count(this, out, |p| p.figs.len() as u32)
}

// ---- The sink ---------------------------------------------------------------

#[repr(C)]
struct Sink {
    hdr: crate::Header,
    /// The path geometry it fills (a reference held).
    path: Obj,
}

impl Drop for Sink {
    fn drop(&mut self) {
        release_object::<Geometry>(self.path);
    }
}

static SINK_VTBL: VTable<15> = VTable([
    sink_query as *const (),
    add_ref as *const (),
    sink_release as *const (),
    traced::sink_SetFillMode as *const (),
    traced::sink_SetSegmentFlags as *const (),
    traced::sink_BeginFigure as *const (),
    traced::sink_AddLines as *const (),
    traced::sink_AddBeziers as *const (),
    traced::sink_EndFigure as *const (),
    traced::sink_Close as *const (),
    traced::sink_AddLine as *const (),
    traced::sink_AddBezier as *const (),
    traced::sink_AddQuadraticBezier as *const (),
    traced::sink_AddQuadraticBeziers as *const (),
    traced::sink_AddArc as *const (),
]);

extern "system" fn sink_query(this: Obj, riid: *const Guid, out: *mut Obj) -> HResult {
    query(this, b"ID2D1GeometrySink", &[IID_SIMPLIFIED_SINK, IID_GEOMETRY_SINK], riid, out)
}

extern "system" fn sink_release(this: Obj) -> u32 {
    release_object::<Sink>(this)
}

/// Runs `f` on the sink's path while it is open (nothing once closed or
/// in error).
fn sink_with(this: Obj, f: impl FnOnce(&mut PathState)) {
    // SAFETY: one of our sinks.
    let path = unsafe { (*(this as *const Sink)).path };
    path_state(path, |s| {
        if s.phase == PathPhase::Open {
            f(s);
        }
    });
}

/// A segment: only inside a figure (else the path is in error).
fn add_segs(this: Obj, segs: impl Iterator<Item = Seg>) {
    sink_with(this, |s| {
        if !s.in_figure {
            s.phase = PathPhase::Error;
            return;
        }
        let Some(f) = s.path.figs.last_mut() else { return };
        for g in segs {
            if !push(&mut f.segs, g) {
                s.phase = PathPhase::Error;
                return;
            }
        }
    });
}

extern "system" fn sink_SetFillMode(this: Obj, mode: u32) {
    sink_with(this, |s| s.path.winding = mode == 1);
}

extern "system" fn sink_SetSegmentFlags(this: Obj, flags: u32) {
    sink_with(this, |s| {
        // D2D1_PATH_SEGMENT_FORCE_UNSTROKED | FORCE_ROUND_LINE_JOIN.
        if flags & !3 != 0 {
            s.bad_flags = true;
        } else if flags != 0 {
            crate::gap(b"ID2D1GeometrySink::SetSegmentFlags", flags.into());
        }
    });
}

extern "system" fn sink_BeginFigure(this: Obj, start: Point, begin: u32) {
    sink_with(this, |s| {
        if s.in_figure {
            s.phase = PathPhase::Error;
            return;
        }
        // D2D1_FIGURE_BEGIN_FILLED 0, HOLLOW 1.
        let f = Fig { start, segs: Vec::new(), closed: false, filled: begin == 0 };
        if push(&mut s.path.figs, f) {
            s.in_figure = true;
        } else {
            s.phase = PathPhase::Error;
        }
    });
}

extern "system" fn sink_EndFigure(this: Obj, end: u32) {
    sink_with(this, |s| {
        if !s.in_figure {
            s.phase = PathPhase::Error;
            return;
        }
        if let Some(f) = s.path.figs.last_mut() {
            // D2D1_FIGURE_END_OPEN 0, CLOSED 1.
            f.closed = end == 1;
        }
        s.in_figure = false;
    });
}

extern "system" fn sink_Close(this: Obj) -> HResult {
    // SAFETY: one of our sinks.
    let path = unsafe { (*(this as *const Sink)).path };
    path_state(path, |s| match s.phase {
        PathPhase::Open if s.bad_flags => {
            s.phase = PathPhase::Error;
            E_INVALIDARG
        }
        PathPhase::Open if !s.in_figure => {
            s.phase = PathPhase::Closed;
            S_OK
        }
        PathPhase::Open => {
            s.phase = PathPhase::Error;
            D2DERR_WRONG_STATE
        }
        _ => D2DERR_WRONG_STATE,
    })
    .unwrap_or(D2DERR_WRONG_STATE)
}

/// Reads `n` items the caller passed (an empty slice for NULL).
fn items<'a, T>(p: *const T, n: u32) -> &'a [T] {
    if p.is_null() || n == 0 {
        &[]
    } else {
        // SAFETY: the caller's array of `n` items.
        unsafe { core::slice::from_raw_parts(p, n as usize) }
    }
}

/// D2D1_BEZIER_SEGMENT.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bezier {
    p1: Point,
    p2: Point,
    p3: Point,
}

/// D2D1_QUADRATIC_BEZIER_SEGMENT.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Quadratic {
    p1: Point,
    p2: Point,
}

/// D2D1_ARC_SEGMENT.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Arc {
    point: Point,
    rx: f32,
    ry: f32,
    rotation: f32,
    sweep: u32,
    size: u32,
}

extern "system" fn sink_AddLines(this: Obj, pts: *const Point, n: u32) {
    add_segs(this, items(pts, n).iter().map(|&p| Seg::Line(p)));
}

extern "system" fn sink_AddBeziers(this: Obj, b: *const Bezier, n: u32) {
    add_segs(this, items(b, n).iter().map(|b| Seg::Cubic(b.p1, b.p2, b.p3)));
}

extern "system" fn sink_AddLine(this: Obj, p: Point) {
    add_segs(this, core::iter::once(Seg::Line(p)));
}

extern "system" fn sink_AddBezier(this: Obj, b: *const Bezier) {
    if let Some(b) = read(b) {
        add_segs(this, core::iter::once(Seg::Cubic(b.p1, b.p2, b.p3)));
    }
}

/// The figure's current point (its start or its last segment's end).
fn current_point(this: Obj) -> Option<Point> {
    // SAFETY: one of our sinks.
    let path = unsafe { (*(this as *const Sink)).path };
    path_state(path, |s| {
        let f = s.path.figs.last()?;
        if !s.in_figure {
            return None;
        }
        Some(match f.segs.last() {
            None => f.start,
            Some(Seg::Line(p)) | Some(Seg::Cubic(_, _, p)) => *p,
        })
    })
    .flatten()
}

/// A quadratic Bézier from `p0` as the cubic that traces it.
fn quad_to_cubic(p0: Point, q: &Quadratic) -> Seg {
    let c1 = pt(p0.x + 2.0 / 3.0 * (q.p1.x - p0.x), p0.y + 2.0 / 3.0 * (q.p1.y - p0.y));
    let c2 = pt(q.p2.x + 2.0 / 3.0 * (q.p1.x - q.p2.x), q.p2.y + 2.0 / 3.0 * (q.p1.y - q.p2.y));
    Seg::Cubic(c1, c2, q.p2)
}

extern "system" fn sink_AddQuadraticBezier(this: Obj, q: *const Quadratic) {
    sink_AddQuadraticBeziers(this, q, 1);
}

extern "system" fn sink_AddQuadraticBeziers(this: Obj, q: *const Quadratic, n: u32) {
    for q in items(q, n) {
        let p0 = current_point(this).unwrap_or(q.p1);
        add_segs(this, core::iter::once(quad_to_cubic(p0, q)));
    }
}

/// AddArc: the elliptical arc to `point` as cubic Béziers of at most a
/// quarter turn each (the endpoint-to-centre conversion of the SVG
/// specification's implementation notes, F.6.5); zero radii draw a line.
extern "system" fn sink_AddArc(this: Obj, a: *const Arc) {
    let Some(a) = read(a) else { return };
    let Some(p0) = current_point(this) else {
        add_segs(this, core::iter::once(Seg::Line(a.point)));
        return;
    };
    let mut segs: Vec<Seg> = Vec::new();
    if arc_to_cubics(p0, &a, &mut segs).is_none() {
        segs.clear();
        let _ = push(&mut segs, Seg::Line(a.point));
    }
    add_segs(this, segs.into_iter());
}

fn arc_to_cubics(p0: Point, a: &Arc, out: &mut Vec<Seg>) -> Option<()> {
    let p1 = a.point;
    if p0 == p1 {
        return Some(());
    }
    let (mut rx, mut ry) = (a.rx.abs(), a.ry.abs());
    if rx == 0.0 || ry == 0.0 {
        push(out, Seg::Line(p1)).then_some(())?;
        return Some(());
    }
    let phi = a.rotation * (core::f32::consts::PI / 180.0);
    let (sp, cp) = (libm::sinf(phi), libm::cosf(phi));
    let (dx, dy) = ((p0.x - p1.x) / 2.0, (p0.y - p1.y) / 2.0);
    let x1 = cp * dx + sp * dy;
    let y1 = -sp * dx + cp * dy;
    let lambda = x1 * x1 / (rx * rx) + y1 * y1 / (ry * ry);
    if lambda > 1.0 {
        let k = libm::sqrtf(lambda);
        rx *= k;
        ry *= k;
    }
    let num = rx * rx * ry * ry - rx * rx * y1 * y1 - ry * ry * x1 * x1;
    let den = rx * rx * y1 * y1 + ry * ry * x1 * x1;
    let mut coef = if den > 0.0 { libm::sqrtf((num / den).max(0.0)) } else { 0.0 };
    // D2D1_SWEEP_DIRECTION_CLOCKWISE 1 (SVG's sweep-flag 1 on a y-down
    // screen), D2D1_ARC_SIZE_LARGE 1.
    let clockwise = a.sweep == 1;
    if (a.size == 1) == clockwise {
        coef = -coef;
    }
    let cx1 = coef * rx * y1 / ry;
    let cy1 = -coef * ry * x1 / rx;
    let cx = cp * cx1 - sp * cy1 + (p0.x + p1.x) / 2.0;
    let cy = sp * cx1 + cp * cy1 + (p0.y + p1.y) / 2.0;
    let angle = |ux: f32, uy: f32| libm::atan2f(uy, ux);
    let t1 = angle((x1 - cx1) / rx, (y1 - cy1) / ry);
    let t2 = angle((-x1 - cx1) / rx, (-y1 - cy1) / ry);
    let mut dt = t2 - t1;
    let tau = 2.0 * core::f32::consts::PI;
    if clockwise && dt < 0.0 {
        dt += tau;
    } else if !clockwise && dt > 0.0 {
        dt -= tau;
    }
    let n = libm::ceilf(dt.abs() / (core::f32::consts::PI / 2.0) - 1e-4).max(1.0) as usize;
    let step = dt / n as f32;
    let k = 4.0 / 3.0 * libm::tanf(step / 4.0);
    let on = |t: f32| {
        let (x, y) = (rx * libm::cosf(t), ry * libm::sinf(t));
        pt(cp * x - sp * y + cx, sp * x + cp * y + cy)
    };
    let tangent = |t: f32| {
        let (x, y) = (-rx * libm::sinf(t), ry * libm::cosf(t));
        pt(cp * x - sp * y, sp * x + cp * y)
    };
    let mut t = t1;
    let mut from = p0;
    for i in 0..n {
        let t_next = t + step;
        let to = if i == n - 1 { p1 } else { on(t_next) };
        let (d0, d1) = (tangent(t), tangent(t_next));
        let c1 = pt(from.x + k * d0.x, from.y + k * d0.y);
        let c2 = pt(to.x - k * d1.x, to.y - k * d1.y);
        push(out, Seg::Cubic(c1, c2, to)).then_some(())?;
        from = to;
        t = t_next;
    }
    Some(())
}

// ---- Geometry realizations (ID2D1GeometryRealization, Direct2D 1.2) -------

/// A geometry prepared for drawing. Direct2D 1.2 tessellates the geometry
/// once, at a flattening tolerance, and draws that tessellation whenever
/// DrawGeometryRealization is called; gala's rasterizer flattens every
/// path as it draws it, so a realization keeps the path itself (and, for
/// a stroked one, the width and stroke style it was made with) and draws
/// like FillGeometry or DrawGeometry would. The pixels are the same; the
/// tolerance asked for has no effect, because nothing is flattened in
/// advance (ARCHITECTURE "Direct2D").
#[repr(C)]
pub struct Realization {
    res: Res,
    path: Path,
    /// A stroked realization's width and its stroke style (None: a
    /// filled one).
    stroke: Option<(f32, ComRef)>,
}

static REALIZATION_VTBL: VTable<4> = VTable([
    realization_query as *const (),
    add_ref as *const (),
    realization_release as *const (),
    crate::traced::get_factory as *const (),
]);

/// Whether `o` is one of this DLL's geometry realizations.
pub fn is_realization(o: Obj) -> bool {
    vtable_of(o) == REALIZATION_VTBL.addr()
}

/// A realization of `path`, filled (`stroke` None) or stroked.
pub fn create_realization(
    factory: Obj,
    path: Path,
    stroke: Option<(f32, Obj)>,
    out: *mut Obj,
) -> HResult {
    give(
        out,
        Realization {
            res: Res::new(REALIZATION_VTBL.addr(), factory),
            path,
            stroke: stroke.map(|(width, style)| (width, ComRef::new(style))),
        },
    )
}

/// How to draw a realization: a copy of its path, and a stroked one's
/// width and style. None when `o` is not one of ours, or on OOM.
pub fn realization_of(o: Obj) -> Option<(Path, Option<(f32, Obj)>)> {
    if !is_realization(o) {
        return None;
    }
    // SAFETY: one of our realizations (its vtable says so).
    let r = unsafe { &*(o as *const Realization) };
    Some((copy_path(&r.path)?, r.stroke.as_ref().map(|(width, style)| (*width, style.0))))
}

extern "system" fn realization_query(this: Obj, riid: *const Guid, out: *mut Obj) -> HResult {
    query(this, b"ID2D1GeometryRealization", &[IID_RESOURCE, IID_GEOMETRY_REALIZATION], riid, out)
}

extern "system" fn realization_release(this: Obj) -> u32 {
    release_object::<Realization>(this)
}

// ==== generated by `cargo xtask gen-trace`: do not edit ====
/// The wrapper of every vtable slot of this module: each records
/// the first call that reaches its method, and every call at all
/// once `trace_from=` has armed one (`cargo xtask gen-trace`).
pub(crate) mod traced {
    use super::*;
    /// ID2D1EllipseGeometry::GetEllipse, traced.
    pub(super) extern "system" fn ellipse_GetEllipse(this: Obj, out: *mut Ellipse) {
        crate::traced!(b"ID2D1EllipseGeometry::GetEllipse", [this, out]);
        super::ellipse_GetEllipse(this, out)
    }
    /// ID2D1Geometry::CombineWithGeometry, traced.
    pub(super) extern "system" fn geo_CombineWithGeometry(
        this: Obj,
        other: Obj,
        mode: u32,
        m: *const Matrix,
        _tolerance: f32,
        sink: Obj,
    ) -> HResult {
        crate::traced!(
            b"ID2D1Geometry::CombineWithGeometry",
            [this, other, mode, m, _tolerance, sink]
        );
        let answer = super::geo_CombineWithGeometry(this, other, mode, m, _tolerance, sink);
        crate::answered_status!(b"ID2D1Geometry::CombineWithGeometry", answer);
        answer
    }
    /// ID2D1Geometry::CompareWithGeometry, traced.
    pub(super) extern "system" fn geo_CompareWithGeometry(
        _this: Obj,
        _other: Obj,
        _m: *const Matrix,
        _tolerance: f32,
        _out: *mut u32,
    ) -> HResult {
        crate::traced!(
            b"ID2D1Geometry::CompareWithGeometry",
            [_this, _other, _m, _tolerance, _out]
        );
        let answer = super::geo_CompareWithGeometry(_this, _other, _m, _tolerance, _out);
        crate::answered_status!(b"ID2D1Geometry::CompareWithGeometry", answer);
        answer
    }
    /// ID2D1Geometry::ComputeArea, traced.
    pub(super) extern "system" fn geo_ComputeArea(
        this: Obj,
        m: *const Matrix,
        _tolerance: f32,
        out: *mut f32,
    ) -> HResult {
        crate::traced!(b"ID2D1Geometry::ComputeArea", [this, m, _tolerance, out]);
        let answer = super::geo_ComputeArea(this, m, _tolerance, out);
        crate::answered_status!(b"ID2D1Geometry::ComputeArea", answer);
        answer
    }
    /// ID2D1Geometry::ComputeLength, traced.
    pub(super) extern "system" fn geo_ComputeLength(
        this: Obj,
        m: *const Matrix,
        _tolerance: f32,
        out: *mut f32,
    ) -> HResult {
        crate::traced!(b"ID2D1Geometry::ComputeLength", [this, m, _tolerance, out]);
        let answer = super::geo_ComputeLength(this, m, _tolerance, out);
        crate::answered_status!(b"ID2D1Geometry::ComputeLength", answer);
        answer
    }
    /// ID2D1Geometry::ComputePointAtLength, traced.
    pub(super) extern "system" fn geo_ComputePointAtLength(
        _this: Obj,
        _length: f32,
        _m: *const Matrix,
        _tolerance: f32,
        _point: *mut Point,
        _tangent: *mut Point,
    ) -> HResult {
        crate::traced!(
            b"ID2D1Geometry::ComputePointAtLength",
            [_this, _length, _m, _tolerance, _point, _tangent]
        );
        let answer =
            super::geo_ComputePointAtLength(_this, _length, _m, _tolerance, _point, _tangent);
        crate::answered_status!(b"ID2D1Geometry::ComputePointAtLength", answer);
        answer
    }
    /// ID2D1Geometry::FillContainsPoint, traced.
    pub(super) extern "system" fn geo_FillContainsPoint(
        this: Obj,
        p: Point,
        m: *const Matrix,
        _tolerance: f32,
        out: *mut i32,
    ) -> HResult {
        crate::traced!(b"ID2D1Geometry::FillContainsPoint", [this, p, m, _tolerance, out]);
        let answer = super::geo_FillContainsPoint(this, p, m, _tolerance, out);
        crate::answered_status!(b"ID2D1Geometry::FillContainsPoint", answer);
        answer
    }
    /// ID2D1Geometry::GetBounds, traced.
    pub(super) extern "system" fn geo_GetBounds(
        this: Obj,
        m: *const Matrix,
        out: *mut RectF,
    ) -> HResult {
        crate::traced!(b"ID2D1Geometry::GetBounds", [this, m, out]);
        let answer = super::geo_GetBounds(this, m, out);
        crate::answered_status!(b"ID2D1Geometry::GetBounds", answer);
        answer
    }
    /// ID2D1Geometry::GetWidenedBounds, traced.
    pub(super) extern "system" fn geo_GetWidenedBounds(
        this: Obj,
        width: f32,
        style: Obj,
        m: *const Matrix,
        _tolerance: f32,
        out: *mut RectF,
    ) -> HResult {
        crate::traced!(
            b"ID2D1Geometry::GetWidenedBounds",
            [this, width, style, m, _tolerance, out]
        );
        let answer = super::geo_GetWidenedBounds(this, width, style, m, _tolerance, out);
        crate::answered_status!(b"ID2D1Geometry::GetWidenedBounds", answer);
        answer
    }
    /// ID2D1Geometry::Outline, traced.
    pub(super) extern "system" fn geo_Outline(
        _this: Obj,
        _m: *const Matrix,
        _tolerance: f32,
        _sink: Obj,
    ) -> HResult {
        crate::traced!(b"ID2D1Geometry::Outline", [_this, _m, _tolerance, _sink]);
        let answer = super::geo_Outline(_this, _m, _tolerance, _sink);
        crate::answered_status!(b"ID2D1Geometry::Outline", answer);
        answer
    }
    /// ID2D1Geometry::Simplify, traced.
    pub(super) extern "system" fn geo_Simplify(
        _this: Obj,
        _option: u32,
        _m: *const Matrix,
        _tolerance: f32,
        _sink: Obj,
    ) -> HResult {
        crate::traced!(b"ID2D1Geometry::Simplify", [_this, _option, _m, _tolerance, _sink]);
        let answer = super::geo_Simplify(_this, _option, _m, _tolerance, _sink);
        crate::answered_status!(b"ID2D1Geometry::Simplify", answer);
        answer
    }
    /// ID2D1Geometry::StrokeContainsPoint, traced.
    pub(super) extern "system" fn geo_StrokeContainsPoint(
        this: Obj,
        p: Point,
        width: f32,
        style: Obj,
        m: *const Matrix,
        _tolerance: f32,
        out: *mut i32,
    ) -> HResult {
        crate::traced!(
            b"ID2D1Geometry::StrokeContainsPoint",
            [this, p, width, style, m, _tolerance, out]
        );
        let answer = super::geo_StrokeContainsPoint(this, p, width, style, m, _tolerance, out);
        crate::answered_status!(b"ID2D1Geometry::StrokeContainsPoint", answer);
        answer
    }
    /// ID2D1Geometry::Tessellate, traced.
    pub(super) extern "system" fn geo_Tessellate(
        _this: Obj,
        _m: *const Matrix,
        _tolerance: f32,
        _sink: Obj,
    ) -> HResult {
        crate::traced!(b"ID2D1Geometry::Tessellate", [_this, _m, _tolerance, _sink]);
        let answer = super::geo_Tessellate(_this, _m, _tolerance, _sink);
        crate::answered_status!(b"ID2D1Geometry::Tessellate", answer);
        answer
    }
    /// ID2D1Geometry::Widen, traced.
    pub(super) extern "system" fn geo_Widen(
        _this: Obj,
        _width: f32,
        _style: Obj,
        _m: *const Matrix,
        _tolerance: f32,
        _sink: Obj,
    ) -> HResult {
        crate::traced!(b"ID2D1Geometry::Widen", [_this, _width, _style, _m, _tolerance, _sink]);
        let answer = super::geo_Widen(_this, _width, _style, _m, _tolerance, _sink);
        crate::answered_status!(b"ID2D1Geometry::Widen", answer);
        answer
    }
    /// ID2D1GeometryGroup::GetFillMode, traced.
    pub(super) extern "system" fn group_GetFillMode(this: Obj) -> u32 {
        crate::traced!(b"ID2D1GeometryGroup::GetFillMode", [this]);
        let answer = super::group_GetFillMode(this);
        crate::answered_call!(b"ID2D1GeometryGroup::GetFillMode", answer);
        answer
    }
    /// ID2D1GeometryGroup::GetSourceGeometries, traced.
    pub(super) extern "system" fn group_GetSourceGeometries(this: Obj, out: *mut Obj, count: u32) {
        crate::traced!(b"ID2D1GeometryGroup::GetSourceGeometries", [this, out, count]);
        super::group_GetSourceGeometries(this, out, count)
    }
    /// ID2D1GeometryGroup::GetSourceGeometryCount, traced.
    pub(super) extern "system" fn group_GetSourceGeometryCount(this: Obj) -> u32 {
        crate::traced!(b"ID2D1GeometryGroup::GetSourceGeometryCount", [this]);
        let answer = super::group_GetSourceGeometryCount(this);
        crate::answered_call!(b"ID2D1GeometryGroup::GetSourceGeometryCount", answer);
        answer
    }
    /// ID2D1PathGeometry::GetFigureCount, traced.
    pub(super) extern "system" fn path_GetFigureCount(this: Obj, out: *mut u32) -> HResult {
        crate::traced!(b"ID2D1PathGeometry::GetFigureCount", [this, out]);
        let answer = super::path_GetFigureCount(this, out);
        crate::answered_status!(b"ID2D1PathGeometry::GetFigureCount", answer);
        answer
    }
    /// ID2D1PathGeometry::GetSegmentCount, traced.
    pub(super) extern "system" fn path_GetSegmentCount(this: Obj, out: *mut u32) -> HResult {
        crate::traced!(b"ID2D1PathGeometry::GetSegmentCount", [this, out]);
        let answer = super::path_GetSegmentCount(this, out);
        crate::answered_status!(b"ID2D1PathGeometry::GetSegmentCount", answer);
        answer
    }
    /// ID2D1PathGeometry::Open, traced.
    pub(super) extern "system" fn path_Open(this: Obj, out: *mut Obj) -> HResult {
        crate::traced!(b"ID2D1PathGeometry::Open", [this, out]);
        let answer = super::path_Open(this, out);
        crate::answered_status!(b"ID2D1PathGeometry::Open", answer);
        answer
    }
    /// ID2D1PathGeometry::Stream, traced.
    pub(super) extern "system" fn path_Stream(_this: Obj, _sink: Obj) -> HResult {
        crate::traced!(b"ID2D1PathGeometry::Stream", [_this, _sink]);
        let answer = super::path_Stream(_this, _sink);
        crate::answered_status!(b"ID2D1PathGeometry::Stream", answer);
        answer
    }
    /// ID2D1RectangleGeometry::GetRect, traced.
    pub(super) extern "system" fn rect_GetRect(this: Obj, out: *mut RectF) {
        crate::traced!(b"ID2D1RectangleGeometry::GetRect", [this, out]);
        super::rect_GetRect(this, out)
    }
    /// ID2D1RoundedRectangleGeometry::GetRoundedRect, traced.
    pub(super) extern "system" fn rounded_GetRoundedRect(this: Obj, out: *mut RoundedRect) {
        crate::traced!(b"ID2D1RoundedRectangleGeometry::GetRoundedRect", [this, out]);
        super::rounded_GetRoundedRect(this, out)
    }
    /// ID2D1GeometrySink::AddArc, traced.
    pub(super) extern "system" fn sink_AddArc(this: Obj, a: *const Arc) {
        crate::traced!(b"ID2D1GeometrySink::AddArc", [this, a]);
        super::sink_AddArc(this, a)
    }
    /// ID2D1GeometrySink::AddBezier, traced.
    pub(super) extern "system" fn sink_AddBezier(this: Obj, b: *const Bezier) {
        crate::traced!(b"ID2D1GeometrySink::AddBezier", [this, b]);
        super::sink_AddBezier(this, b)
    }
    /// ID2D1GeometrySink::AddBeziers, traced.
    pub(super) extern "system" fn sink_AddBeziers(this: Obj, b: *const Bezier, n: u32) {
        crate::traced!(b"ID2D1GeometrySink::AddBeziers", [this, b, n]);
        super::sink_AddBeziers(this, b, n)
    }
    /// ID2D1GeometrySink::AddLine, traced.
    pub(super) extern "system" fn sink_AddLine(this: Obj, p: Point) {
        crate::traced!(b"ID2D1GeometrySink::AddLine", [this, p]);
        super::sink_AddLine(this, p)
    }
    /// ID2D1GeometrySink::AddLines, traced.
    pub(super) extern "system" fn sink_AddLines(this: Obj, pts: *const Point, n: u32) {
        crate::traced!(b"ID2D1GeometrySink::AddLines", [this, pts, n]);
        super::sink_AddLines(this, pts, n)
    }
    /// ID2D1GeometrySink::AddQuadraticBezier, traced.
    pub(super) extern "system" fn sink_AddQuadraticBezier(this: Obj, q: *const Quadratic) {
        crate::traced!(b"ID2D1GeometrySink::AddQuadraticBezier", [this, q]);
        super::sink_AddQuadraticBezier(this, q)
    }
    /// ID2D1GeometrySink::AddQuadraticBeziers, traced.
    pub(super) extern "system" fn sink_AddQuadraticBeziers(this: Obj, q: *const Quadratic, n: u32) {
        crate::traced!(b"ID2D1GeometrySink::AddQuadraticBeziers", [this, q, n]);
        super::sink_AddQuadraticBeziers(this, q, n)
    }
    /// ID2D1GeometrySink::BeginFigure, traced.
    pub(super) extern "system" fn sink_BeginFigure(this: Obj, start: Point, begin: u32) {
        crate::traced!(b"ID2D1GeometrySink::BeginFigure", [this, start, begin]);
        super::sink_BeginFigure(this, start, begin)
    }
    /// ID2D1GeometrySink::Close, traced.
    pub(super) extern "system" fn sink_Close(this: Obj) -> HResult {
        crate::traced!(b"ID2D1GeometrySink::Close", [this]);
        let answer = super::sink_Close(this);
        crate::answered_status!(b"ID2D1GeometrySink::Close", answer);
        answer
    }
    /// ID2D1GeometrySink::EndFigure, traced.
    pub(super) extern "system" fn sink_EndFigure(this: Obj, end: u32) {
        crate::traced!(b"ID2D1GeometrySink::EndFigure", [this, end]);
        super::sink_EndFigure(this, end)
    }
    /// ID2D1GeometrySink::SetFillMode, traced.
    pub(super) extern "system" fn sink_SetFillMode(this: Obj, mode: u32) {
        crate::traced!(b"ID2D1GeometrySink::SetFillMode", [this, mode]);
        super::sink_SetFillMode(this, mode)
    }
    /// ID2D1GeometrySink::SetSegmentFlags, traced.
    pub(super) extern "system" fn sink_SetSegmentFlags(this: Obj, flags: u32) {
        crate::traced!(b"ID2D1GeometrySink::SetSegmentFlags", [this, flags]);
        super::sink_SetSegmentFlags(this, flags)
    }
}
