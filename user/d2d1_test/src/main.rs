//! Direct2D (d2d1.dll, d2d1.h) as Office draws with it (ROADMAP OF): the
//! factory, software render targets over WIC bitmaps, GDI device contexts
//! and windows, brushes, geometries and the drawing calls. Expected values
//! are those of Microsoft's documentation and of Wine's d2d1 conformance
//! tests, which run on Windows (dlls/d2d1/tests/d2d1.c: test_mt_factory,
//! test_desktop_dpi, test_invert_matrix, test_skew_matrix,
//! test_wic_target_format, test_clip, test_path_geometry, test_dc_target,
//! test_hwnd_target, test_color_brush), and of what any rasterizer must
//! give: pixels well inside a shape take its colour, pixels well outside
//! keep theirs, aliased edges on pixel centres.
//!
//! - Exports: Office imports d2d1 by ordinal; #1 to #5 are
//!   D2D1CreateFactory, D2D1MakeRotateMatrix, D2D1MakeSkewMatrix,
//!   D2D1IsMatrixInvertible and D2D1InvertMatrix.
//! - The factory: a type past MULTI_THREADED is E_INVALIDARG; both kinds
//!   answer ID2D1Multithread, protected only when multi-threaded; the
//!   desktop DPI is positive.
//! - Matrices: Wine's inversion table (exact, signed zeros), its skew
//!   table, a quarter-turn rotation.
//! - A WIC bitmap target: its formats (the bitmap's; another asked for is
//!   E_INVALIDARG), size, DPI rules (SetDpi), transform and antialias
//!   defaults; Clear, aliased and antialiased FillRectangle, transforms,
//!   clips (Clear inside one too), DrawLine and DrawRectangle widths,
//!   FillEllipse, FillRoundedRectangle, linear and radial gradients, a
//!   bitmap brush that wraps, DrawBitmap (scaled, nearest neighbour),
//!   CreateBitmapFromWicBitmap; EndDraw without BeginDraw
//!   D2DERR_WRONG_STATE.
//! - Drawing state blocks: a block's defaults (per-primitive
//!   antialiasing, the default text antialiasing, no tags, the identity
//!   transform, source-over, DIPs, no rendering parameters), that one
//!   object answers ID2D1Resource, ID2D1DrawingStateBlock and
//!   ID2D1DrawingStateBlock1 whichever factory interface made it, the
//!   descriptions and the parameters round-tripped, that the 1.0
//!   SetDescription leaves the primitive blend and the unit mode as they
//!   stand, and a render target's state saved into a block and restored
//!   from one (a block the target never wrote into included).
//! - Brushes: a solid brush's colour, opacity 1 and identity transform.
//! - Meshes: a mesh is one object with ID2D1Mesh and ID2D1Resource and
//!   carries its target's factory; only one tessellation sink is open at a
//!   time (a second Open, a second Close and an Open after Close are
//!   D2DERR_WRONG_STATE, and triangles added after Close are dropped).
//!   FillMesh fills the pixels whose centre is inside a triangle, with a
//!   centre on a right or bottom edge outside (Direct3D's top-left rule),
//!   whatever way the triangle is wound; it goes through the transform,
//!   the clip and the brush's opacity. The antialias mode is read when
//!   FillMesh is called, and a mesh is drawn aliased only: a frame that
//!   fills one per primitive ends with D2DERR_WRONG_STATE, and so does a
//!   frame that fills a mesh whose sink is still open or that was never
//!   opened at all (such a mesh can still be opened afterwards). A mesh
//!   of another target of the same factory draws; one of another factory
//!   ends the frame with D2DERR_WRONG_FACTORY. Every triangle blends on
//!   its own, as the hardware draws a triangle list, so two that overlap
//!   blend twice under a half transparent brush.
//! - Geometries: a path geometry's states (counts D2DERR_WRONG_STATE until
//!   Close, a second Close D2DERR_WRONG_STATE), its figure and segment
//!   counts (a closed figure's closing line counted), the fill modes
//!   (FillContainsPoint and pixels), Béziers, an ellipse's bounds, a
//!   rectangle geometry's GetRect, and the area a fill would cover
//!   under each fill mode (concentric figures wound the same way and
//!   against each other, a figure that crosses itself), against the
//!   perimeter ComputeLength answers whatever the mode.
//! - Geometry groups: the creation errors (a fill mode past WINDING
//!   E_INVALIDARG, another factory's source D2DERR_WRONG_FACTORY), the
//!   reference a group takes to each source and hands back through
//!   GetSourceGeometries (the slots past them zeroed, a count of 0
//!   untouched), its own fill mode over the sources' figures (a hole
//!   under alternate, filled under winding), the union bounds, the sum
//!   of the lengths, a group of groups, an empty group's
//!   nothing-to-measure bounds, and a source whose sink is still open
//!   (the figures built so far).
//! - A DC target: the unsupported formats, size 0 before BindDC, EndDraw
//!   without a DC D2DERR_WRONG_STATE, BindDC's argument errors (keeping
//!   the old binding), pixels through GetPixel, content kept across an
//!   empty frame and around a partial fill.
//! - A window target: its formats, a window it is not E_INVALIDARG,
//!   hardware asked for (served on Windows by its adapter, on gala in
//!   software), Resize, GetHwnd, a frame drawn.
//!
//! What Windows does that the documentation leaves open is printed as
//! `info` lines: drawing outside BeginDraw, CreateBitmapFromWicBitmap of
//! a 32bppBGRA (straight) bitmap, and antialiased edge values.
//!
//! `d2d1_test window` opens a window drawn with Direct2D (a window
//! target) and prints `d2d1_test: window drawn` after its first frame;
//! it ends on the key q (the screen scenario `d2d1_window`).
//!
//! Prints `d2d1_test: ok`, or `d2d1_test: check N got X (line L)` and
//! exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ntrt as _;

const NAME: &str = "d2d1_test";

type Handle = usize;
type Hr = i32;
type Guid = [u8; 16];
type Obj = *mut c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, overlapped: usize) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn GetModuleHandleA(name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> usize;
    fn GetCommandLineW() -> *const u16;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegisterClassExW(wc: *const WndClassExW) -> u16;
    #[allow(clippy::too_many_arguments)]
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: Handle,
        menu: Handle,
        instance: Handle,
        param: *mut c_void,
    ) -> Handle;
    fn DefWindowProcW(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn DestroyWindow(hwnd: Handle) -> i32;
    fn GetMessageW(msg: *mut Msg, hwnd: Handle, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostQuitMessage(code: i32);
    fn BeginPaint(hwnd: Handle, ps: *mut [u8; 72]) -> Handle;
    fn EndPaint(hwnd: Handle, ps: *const [u8; 72]) -> i32;
    fn FillRect(hdc: Handle, rect: *const [i32; 4], brush: Handle) -> i32;
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: Handle) -> Handle;
    fn DeleteDC(hdc: Handle) -> i32;
    fn CreateDIBSection(
        hdc: Handle,
        info: *const u8,
        usage: u32,
        bits: *mut *mut u8,
        section: Handle,
        offset: u32,
    ) -> Handle;
    fn SelectObject(hdc: Handle, object: Handle) -> Handle;
    fn DeleteObject(object: Handle) -> i32;
    fn GetPixel(hdc: Handle, x: i32, y: i32) -> u32;
    fn GetStockObject(index: i32) -> Handle;
}

#[link(name = "dwrite", kind = "raw-dylib")]
unsafe extern "system" {
    fn DWriteCreateFactory(kind: u32, iid: *const Guid, out: *mut Obj) -> Hr;
}

#[link(name = "windowscodecs", kind = "raw-dylib")]
unsafe extern "system" {
    fn WICCreateImagingFactory_Proxy(version: u32, out: *mut Obj) -> Hr;
}

#[link(name = "d2d1", kind = "raw-dylib")]
unsafe extern "system" {
    fn D2D1CreateFactory(kind: u32, iid: *const Guid, options: *const u32, out: *mut Obj) -> Hr;
    fn D2D1MakeRotateMatrix(angle: f32, center: Point, out: *mut Matrix);
    fn D2D1MakeSkewMatrix(ax: f32, ay: f32, center: Point, out: *mut Matrix);
    fn D2D1IsMatrixInvertible(m: *const Matrix) -> i32;
    fn D2D1InvertMatrix(m: *mut Matrix) -> i32;
}

const S_OK: Hr = 0;
const E_INVALIDARG: Hr = 0x8007_0057_u32 as i32;
const E_NOINTERFACE: Hr = 0x8000_4002_u32 as i32;
const D2DERR_WRONG_STATE: Hr = 0x8899_0001_u32 as i32;
const D2DERR_WRONG_FACTORY: Hr = 0x8899_0012_u32 as i32;
const D2DERR_UNSUPPORTED_PIXEL_FORMAT: Hr = 0x8898_2f80_u32 as i32;

const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

const IID_IUNKNOWN: Guid = guid(0, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_FACTORY: Guid =
    guid(0x0615_2247, 0x6f50, 0x465a, [0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07]);
const IID_FACTORY1: Guid =
    guid(0xbb12_d362, 0xdaee, 0x4b9a, [0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f]);
const IID_RESOURCE: Guid =
    guid(0x2cd9_0691, 0x12e2, 0x11dc, [0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9]);
const IID_MESH: Guid =
    guid(0x2cd9_06c2, 0x12e2, 0x11dc, [0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9]);
const IID_TESSELLATION_SINK: Guid =
    guid(0x2cd9_06c1, 0x12e2, 0x11dc, [0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9]);
const IID_STATE_BLOCK: Guid =
    guid(0x2850_6e39, 0xebf6, 0x46a1, [0xbb, 0x47, 0xfd, 0x85, 0x56, 0x5a, 0xb9, 0x57]);
const IID_STATE_BLOCK1: Guid =
    guid(0x689f_1f85, 0xc72e, 0x4e33, [0x8f, 0x19, 0x85, 0x75, 0x4e, 0xfd, 0x5a, 0xce]);
const IID_DWRITE_FACTORY: Guid =
    guid(0xb859_ee5a, 0xd838, 0x4b5b, [0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48]);
const IID_MULTITHREAD: Guid =
    guid(0x31e6_e7bc, 0xe0ff, 0x4d46, [0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3]);
const IID_RENDER_TARGET: Guid =
    guid(0x2cd9_0694, 0x12e2, 0x11dc, [0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9]);
const IID_GEOMETRY: Guid =
    guid(0x2cd9_06a1, 0x12e2, 0x11dc, [0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9]);
const IID_RECT_GEOMETRY: Guid =
    guid(0x2cd9_06a2, 0x12e2, 0x11dc, [0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9]);
const IID_GEOMETRY_GROUP: Guid =
    guid(0x2cd9_06a6, 0x12e2, 0x11dc, [0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9]);

const fn wic_format(last: u8) -> Guid {
    guid(0x6fdd_c324, 0x4e03, 0x4bfe, [0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, last])
}
const BGR32: Guid = wic_format(0x0e);
const BGRA32: Guid = wic_format(0x0f);
const PBGRA32: Guid = wic_format(0x10);

const B8G8R8A8: u32 = 87;
const R8G8B8A8: u32 = 28;
const ALPHA_UNKNOWN: u32 = 0;
const ALPHA_PREMULTIPLIED: u32 = 1;
const ALPHA_STRAIGHT: u32 = 2;
const ALPHA_IGNORE: u32 = 3;
const ALIASED: u32 = 1;
const PER_PRIMITIVE: u32 = 0;
const TYPE_DEFAULT: u32 = 0;
const TYPE_HARDWARE: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq)]
struct Point {
    x: f32,
    y: f32,
}

const fn pt(x: f32, y: f32) -> Point {
    Point { x, y }
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq)]
struct RectF {
    l: f32,
    t: f32,
    r: f32,
    b: f32,
}

const fn rc(l: f32, t: f32, r: f32, b: f32) -> RectF {
    RectF { l, t, r, b }
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq)]
struct ColorF {
    r: f32,
    g: f32,
    b: f32,
    a: f32,
}

const fn color(r: f32, g: f32, b: f32, a: f32) -> ColorF {
    ColorF { r, g, b, a }
}

const RED: ColorF = color(1.0, 0.0, 0.0, 1.0);
const GREEN: ColorF = color(0.0, 1.0, 0.0, 1.0);
const BLUE: ColorF = color(0.0, 0.0, 1.0, 1.0);
const WHITE: ColorF = color(1.0, 1.0, 1.0, 1.0);
const BLACK: ColorF = color(0.0, 0.0, 0.0, 1.0);

#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
struct Matrix {
    m: [f32; 6],
}

const IDENTITY: Matrix = Matrix { m: [1.0, 0.0, 0.0, 1.0, 0.0, 0.0] };

const fn translate(x: f32, y: f32) -> Matrix {
    Matrix { m: [1.0, 0.0, 0.0, 1.0, x, y] }
}

/// D2D1_STROKE_STYLE_PROPERTIES.
#[repr(C)]
struct StrokeProps {
    start_cap: u32,
    end_cap: u32,
    dash_cap: u32,
    join: u32,
    miter_limit: f32,
    dash_style: u32,
    dash_offset: f32,
}

/// D2D1_DRAWING_STATE_DESCRIPTION.
#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
struct StateDesc {
    antialias: u32,
    text_antialias: u32,
    tag1: u64,
    tag2: u64,
    transform: Matrix,
}

/// D2D1_DRAWING_STATE_DESCRIPTION1.
#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
struct StateDesc1 {
    base: StateDesc,
    primitive_blend: u32,
    unit_mode: u32,
}

/// A description read back, every field written over a sentinel first
/// (an untouched field shows as 0x5a5a5a5a or the sentinel transform).
fn desc_of(o: Obj, i: usize) -> StateDesc {
    let mut v = SENTINEL;
    let f: extern "system" fn(Obj, *mut StateDesc) = unsafe { m(o, i) };
    f(o, &mut v);
    v
}

fn desc1_of(o: Obj, i: usize) -> StateDesc1 {
    let mut v = StateDesc1 { base: SENTINEL, primitive_blend: 0x5a5a_5a5a, unit_mode: 0x5a5a_5a5a };
    let f: extern "system" fn(Obj, *mut StateDesc1) = unsafe { m(o, i) };
    f(o, &mut v);
    v
}

const SENTINEL: StateDesc = StateDesc {
    antialias: 0x5a5a_5a5a,
    text_antialias: 0x5a5a_5a5a,
    tag1: 0x5a5a_5a5a,
    tag2: 0x5a5a_5a5a,
    transform: Matrix { m: [9.0; 6] },
};

/// A method handing back an object through its only argument, without an
/// HRESULT (GetTextRenderingParams, GetFactory).
fn out_obj(o: Obj, i: usize) -> Obj {
    let mut out = null_mut();
    let f: extern "system" fn(Obj, *mut Obj) = unsafe { m(o, i) };
    f(o, &mut out);
    out
}

/// D2D1_TRIANGLE, the only thing a tessellation sink takes.
#[repr(C)]
#[derive(Clone, Copy)]
struct Triangle {
    a: Point,
    b: Point,
    c: Point,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq)]
struct PixelFormat {
    format: u32,
    alpha: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TargetProps {
    kind: u32,
    format: PixelFormat,
    dpi_x: f32,
    dpi_y: f32,
    usage: u32,
    min_level: u32,
}

const fn props(format: u32, alpha: u32) -> TargetProps {
    TargetProps {
        kind: TYPE_DEFAULT,
        format: PixelFormat { format, alpha },
        dpi_x: 0.0,
        dpi_y: 0.0,
        usage: 0,
        min_level: 0,
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HwndProps {
    hwnd: Handle,
    w: u32,
    h: u32,
    present: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SizeF {
    w: f32,
    h: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SizeU {
    w: u32,
    h: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ellipse {
    c: Point,
    rx: f32,
    ry: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RoundedRect {
    r: RectF,
    rx: f32,
    ry: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Stop {
    pos: f32,
    c: ColorF,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BitmapProps {
    format: PixelFormat,
    dpi_x: f32,
    dpi_y: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Bezier {
    p1: Point,
    p2: Point,
    p3: Point,
}

#[repr(C)]
struct WndClassExW {
    size: u32,
    style: u32,
    proc_: extern "system" fn(Handle, u32, usize, isize) -> isize,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu_name: *const u16,
    class_name: *const u16,
    icon_small: Handle,
}

#[repr(C)]
struct Msg {
    hwnd: Handle,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: [i32; 2],
    private: u32,
}

// ---- Output and checks -------------------------------------------------------------

struct Line {
    buf: [u8; 200],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 200], n: 0 }
    }

    fn s(mut self, s: &[u8]) -> Self {
        for &b in s {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
        self
    }

    fn dec(self, v: u64) -> Self {
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut v = v;
        loop {
            i -= 1;
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.s(&d[i..])
    }

    fn hex(self, v: u64) -> Self {
        let mut d = [0u8; 18];
        d[0] = b'0';
        d[1] = b'x';
        for i in 0..16 {
            d[2 + i] = b"0123456789abcdef"[((v >> (60 - 4 * i)) & 0xf) as usize];
        }
        self.s(&d)
    }

    fn print(self) {
        let mut written = 0;
        // SAFETY: our buffer; the standard output handle.
        unsafe {
            WriteFile(
                GetStdHandle(-11i32 as u32),
                self.buf.as_ptr(),
                self.n as u32,
                &mut written,
                0,
            )
        };
    }
}

fn say(what: &str) {
    Line::new().s(NAME.as_bytes()).s(b": ").s(what.as_bytes()).s(b"\r\n").print();
}

/// An `info` line: what Windows answers, for the record (not checked).
fn info(what: &str, v: u64) {
    Line::new()
        .s(NAME.as_bytes())
        .s(b": info ")
        .s(what.as_bytes())
        .s(b" ")
        .hex(v)
        .s(b"\r\n")
        .print();
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        Line::new()
            .s(NAME.as_bytes())
            .s(b": check ")
            .dec(u64::from(self.0))
            .s(b" got ")
            .hex(got)
            .s(b" (line ")
            .dec(u64::from(core::panic::Location::caller().line()))
            .s(b")\r\n")
            .print();
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    #[track_caller]
    fn hr(&mut self, got: Hr, want: Hr) -> Result<(), u32> {
        self.ok(got == want, got as u32 as u64)
    }

    /// A float that should be `want` within `eps` (its bits reported).
    #[track_caller]
    fn near(&mut self, got: f32, want: f32, eps: f32) -> Result<(), u32> {
        self.ok((got - want).abs() <= eps, u64::from(got.to_bits()))
    }

    /// A 0xAARRGGBB pixel that should be `want`.
    #[track_caller]
    fn px(&mut self, got: u32, want: u32) -> Result<(), u32> {
        self.ok(got == want, u64::from(got))
    }
}

// ---- COM calls ------------------------------------------------------------------------

/// Method `i` of COM object `o`, as function type `F`.
///
/// # Safety
/// `o` is a live COM object whose vtable has slot `i` of type `F`.
unsafe fn m<F: Copy>(o: Obj, i: usize) -> F {
    // SAFETY: as the caller promises.
    unsafe {
        let vt = *(o as *const *const usize);
        core::mem::transmute_copy::<usize, F>(&*vt.add(i))
    }
}

// SAFETY (every helper below): `o` is a live COM object of the interface
// whose method it calls, with d2d1.h's (or wincodec.h's) slot order.
fn release(o: Obj) -> u32 {
    unsafe { m::<extern "system" fn(Obj) -> u32>(o, 2)(o) }
}

fn qi(o: Obj, iid: &Guid) -> (Hr, Obj) {
    let mut out = null_mut();
    let f: extern "system" fn(Obj, *const Guid, *mut Obj) -> Hr = unsafe { m(o, 0) };
    (f(o, iid, &mut out), out)
}

/// A call returning an object through its only argument.
fn obj0(o: Obj, i: usize) -> (Hr, Obj) {
    let mut out = null_mut();
    let f: extern "system" fn(Obj, *mut Obj) -> Hr = unsafe { m(o, i) };
    (f(o, &mut out), out)
}

/// A call returning an object through its last argument.
fn obj1<A>(o: Obj, i: usize, a: A) -> (Hr, Obj) {
    let mut out = null_mut();
    let f: extern "system" fn(Obj, A, *mut Obj) -> Hr = unsafe { m(o, i) };
    (f(o, a, &mut out), out)
}

fn obj2<A, B>(o: Obj, i: usize, a: A, b: B) -> (Hr, Obj) {
    let mut out = null_mut();
    let f: extern "system" fn(Obj, A, B, *mut Obj) -> Hr = unsafe { m(o, i) };
    (f(o, a, b, &mut out), out)
}

fn obj3<A, B, C>(o: Obj, i: usize, a: A, b: B, c: C) -> (Hr, Obj) {
    let mut out = null_mut();
    let f: extern "system" fn(Obj, A, B, C, *mut Obj) -> Hr = unsafe { m(o, i) };
    (f(o, a, b, c, &mut out), out)
}

fn call0(o: Obj, i: usize) {
    let f: extern "system" fn(Obj) = unsafe { m(o, i) };
    f(o)
}

fn call1<A>(o: Obj, i: usize, a: A) {
    let f: extern "system" fn(Obj, A) = unsafe { m(o, i) };
    f(o, a)
}

fn call2<A, B>(o: Obj, i: usize, a: A, b: B) {
    let f: extern "system" fn(Obj, A, B) = unsafe { m(o, i) };
    f(o, a, b)
}

fn hr0(o: Obj, i: usize) -> Hr {
    let f: extern "system" fn(Obj) -> Hr = unsafe { m(o, i) };
    f(o)
}

fn hr1<A>(o: Obj, i: usize, a: A) -> Hr {
    let f: extern "system" fn(Obj, A) -> Hr = unsafe { m(o, i) };
    f(o, a)
}

fn u32_0(o: Obj, i: usize) -> u32 {
    let f: extern "system" fn(Obj) -> u32 = unsafe { m(o, i) };
    f(o)
}

/// A method returning a structure: through a hidden pointer after `this`
/// (the C++ ABI for methods).
fn ret<T: Default>(o: Obj, i: usize) -> T {
    let mut v = T::default();
    let f: extern "system" fn(Obj, *mut T) -> *mut T = unsafe { m(o, i) };
    f(o, &mut v);
    v
}

// The factory's slots (ID2D1Factory).
const F_GET_DESKTOP_DPI: usize = 4;
const F_CREATE_RECT_GEOMETRY: usize = 5;
const F_CREATE_ROUNDED_RECT_GEOMETRY: usize = 6;
const F_CREATE_ELLIPSE_GEOMETRY: usize = 7;
const F_CREATE_GEOMETRY_GROUP: usize = 8;
const F_CREATE_PATH_GEOMETRY: usize = 10;
const F_CREATE_STROKE_STYLE: usize = 11;
const F_CREATE_STATE_BLOCK: usize = 12;
const F_CREATE_WIC_TARGET: usize = 13;
const F_CREATE_HWND_TARGET: usize = 14;
const F_CREATE_DC_TARGET: usize = 16;

// ID2D1Geometry's slots, and ID2D1GeometryGroup's own after them.
const GEO_COMBINE: usize = 11;
const GEO_COMPUTE_AREA: usize = 13;
const GEO_COMPUTE_LENGTH: usize = 14;
const GG_GET_FILL_MODE: usize = 17;
const GG_GET_SOURCE_COUNT: usize = 18;
const GG_GET_SOURCES: usize = 19;

// ID2D1RenderTarget's slots.
const RT_CREATE_BITMAP: usize = 4;
const RT_CREATE_BITMAP_FROM_WIC: usize = 5;
const RT_CREATE_BITMAP_BRUSH: usize = 7;
const RT_CREATE_SOLID_BRUSH: usize = 8;
const RT_CREATE_MESH: usize = 14;
const RT_CREATE_STOPS: usize = 9;
const RT_CREATE_LINEAR: usize = 10;
const RT_CREATE_RADIAL: usize = 11;
const RT_DRAW_LINE: usize = 15;
const RT_DRAW_RECTANGLE: usize = 16;
const RT_FILL_RECTANGLE: usize = 17;
const RT_FILL_ROUNDED: usize = 19;
const RT_DRAW_ELLIPSE: usize = 20;
const RT_FILL_ELLIPSE: usize = 21;
const RT_DRAW_GEOMETRY: usize = 22;
const RT_FILL_GEOMETRY: usize = 23;
const RT_FILL_MESH: usize = 24;
const RT_DRAW_BITMAP: usize = 26;
const RT_SET_TRANSFORM: usize = 30;
const RT_GET_TRANSFORM: usize = 31;
const RT_SET_AA: usize = 32;
const RT_GET_AA: usize = 33;
const RT_SET_TEXT_AA: usize = 34;
const RT_GET_TEXT_AA: usize = 35;
const RT_SET_TEXT_PARAMS: usize = 36;
const RT_GET_TEXT_PARAMS: usize = 37;
const RT_SET_TAGS: usize = 38;
const RT_GET_TAGS: usize = 39;
const RT_SAVE_STATE: usize = 43;
const RT_RESTORE_STATE: usize = 44;
const RT_PUSH_CLIP: usize = 45;
const RT_POP_CLIP: usize = 46;
const RT_CLEAR: usize = 47;
const RT_BEGIN: usize = 48;
const RT_END: usize = 49;
const RT_GET_PIXEL_FORMAT: usize = 50;
const RT_SET_DPI: usize = 51;
const RT_GET_DPI: usize = 52;
const RT_GET_SIZE: usize = 53;
const RT_GET_PIXEL_SIZE: usize = 54;
const HWND_RESIZE: usize = 58;
const HWND_GET_HWND: usize = 59;
const DC_BIND: usize = 57;

// ID2D1Factory1's CreateDrawingStateBlock, and the state block's own
// slots (ID2D1DrawingStateBlock; the last two are
// ID2D1DrawingStateBlock1's description).
const F1_CREATE_STATE_BLOCK: usize = 20;
const SB_GET_FACTORY: usize = 3;
const SB_GET_DESC: usize = 4;
const SB_SET_DESC: usize = 5;
const SB_SET_PARAMS: usize = 6;
const SB_GET_PARAMS: usize = 7;
const SB_GET_DESC1: usize = 8;
const SB_SET_DESC1: usize = 9;

/// ID2D1Brush::SetOpacity, and a mesh's and a tessellation sink's own
/// slots (ID2D1Mesh::Open, ID2D1TessellationSink::AddTriangles/Close).
const BRUSH_SET_OPACITY: usize = 4;
const MESH_GET_FACTORY: usize = 3;
const MESH_OPEN: usize = 4;
const SINK_ADD_TRIANGLES: usize = 3;
const SINK_CLOSE: usize = 4;

/// IDWriteFactory::CreateRenderingParams.
const DW_CREATE_PARAMS: usize = 10;

fn end_draw(rt: Obj) -> Hr {
    let f: extern "system" fn(Obj, *mut u64, *mut u64) -> Hr = unsafe { m(rt, RT_END) };
    f(rt, null_mut(), null_mut())
}

fn dpi(rt: Obj) -> (f32, f32) {
    let (mut x, mut y) = (0.0f32, 0.0f32);
    call2(rt, RT_GET_DPI, &mut x as *mut f32, &mut y as *mut f32);
    (x, y)
}

fn solid(rt: Obj, c: ColorF) -> Obj {
    obj2(rt, RT_CREATE_SOLID_BRUSH, &c as *const ColorF, null::<u8>()).1
}

fn draw_line(rt: Obj, a: Point, b: Point, brush: Obj, width: f32) {
    let f: extern "system" fn(Obj, Point, Point, Obj, f32, Obj) = unsafe { m(rt, RT_DRAW_LINE) };
    f(rt, a, b, brush, width, null_mut())
}

fn fill_geometry(rt: Obj, g: Obj, brush: Obj) {
    let f: extern "system" fn(Obj, Obj, Obj, Obj) = unsafe { m(rt, RT_FILL_GEOMETRY) };
    f(rt, g, brush, null_mut())
}

fn fill_rect(rt: Obj, r: RectF, brush: Obj) {
    call2(rt, RT_FILL_RECTANGLE, &r as *const RectF, brush);
}

fn clear(rt: Obj, c: ColorF) {
    call1(rt, RT_CLEAR, &c as *const ColorF);
}

// ---- WIC bitmaps and their pixels -----------------------------------------------------

/// IWICImagingFactory::CreateBitmap (cache on load).
fn wic_bitmap(wic: Obj, w: u32, h: u32, format: &Guid) -> Obj {
    let mut out = null_mut();
    let f: extern "system" fn(Obj, u32, u32, *const Guid, u32, *mut Obj) -> Hr =
        unsafe { m(wic, 17) };
    f(wic, w, h, format, 2, &mut out);
    out
}

/// IWICImagingFactory::CreateBitmapFromMemory.
fn wic_from_memory(wic: Obj, w: u32, h: u32, format: &Guid, data: &[u8]) -> Obj {
    let mut out = null_mut();
    let f: extern "system" fn(Obj, u32, u32, *const Guid, u32, u32, *const u8, *mut Obj) -> Hr =
        unsafe { m(wic, 20) };
    f(wic, w, h, format, w * 4, data.len() as u32, data.as_ptr(), &mut out);
    out
}

/// Pixel (x, y) of a 32 bpp WIC bitmap `w` wide, as 0xAARRGGBB.
fn wic_pixel(b: Obj, w: u32, x: u32, y: u32) -> u32 {
    let rect = [x as i32, y as i32, 1, 1];
    let mut px = [0u8; 4];
    let f: extern "system" fn(Obj, *const [i32; 4], u32, u32, *mut u8) -> Hr = unsafe { m(b, 7) };
    f(b, &rect, w * 4, 4, px.as_mut_ptr());
    u32::from_le_bytes(px)
}

/// A WIC target over a new `w` x `h` PBGRA bitmap, drawing begun and
/// cleared to white.
struct Canvas {
    bitmap: Obj,
    rt: Obj,
    w: u32,
}

impl Canvas {
    fn new(f: Obj, wic: Obj, w: u32, h: u32, aa: u32) -> Canvas {
        let bitmap = wic_bitmap(wic, w, h, &PBGRA32);
        let p = props(0, 0);
        let rt = obj2(f, F_CREATE_WIC_TARGET, bitmap, &p as *const TargetProps).1;
        call1(rt, RT_SET_AA, aa);
        call0(rt, RT_BEGIN);
        clear(rt, WHITE);
        Canvas { bitmap, rt, w }
    }

    /// Ends drawing (its result) and keeps the pixels for `at`.
    fn end(&self) -> Hr {
        end_draw(self.rt)
    }

    fn at(&self, x: u32, y: u32) -> u32 {
        wic_pixel(self.bitmap, self.w, x, y)
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        release(self.rt);
        release(self.bitmap);
    }
}

fn channel(px: u32, shift: u32) -> u32 {
    (px >> shift) & 0xff
}

fn section(name: &str) {
    Line::new().s(NAME.as_bytes()).s(b": ").s(name.as_bytes()).s(b"\r\n").print();
}

// ---- The sections ------------------------------------------------------------------------

fn exports(c: &mut Checks) -> Result<(), u32> {
    section("exports");
    // SAFETY: NUL-terminated names; the module is loaded (imported).
    unsafe {
        let d = GetModuleHandleA(c"d2d1.dll".as_ptr().cast());
        c.ok(d != 0, 0)?;
        for (ordinal, name) in [
            (1usize, c"D2D1CreateFactory"),
            (2, c"D2D1MakeRotateMatrix"),
            (3, c"D2D1MakeSkewMatrix"),
            (4, c"D2D1IsMatrixInvertible"),
            (5, c"D2D1InvertMatrix"),
        ] {
            let by_name = GetProcAddress(d, name.as_ptr().cast());
            c.ok(by_name != 0, ordinal as u64)?;
            c.eq(GetProcAddress(d, core::ptr::without_provenance(ordinal)) as u64, by_name as u64)?;
        }
    }
    Ok(())
}

fn factory(c: &mut Checks) -> Result<Obj, u32> {
    section("factory");
    let mut f = null_mut();
    // SAFETY: valid arguments.
    unsafe {
        c.hr(D2D1CreateFactory(2, &IID_FACTORY, null(), &mut f), E_INVALIDARG)?;
        c.ok(f.is_null(), f as u64)?;
        c.hr(D2D1CreateFactory(0, &IID_FACTORY, null(), &mut f), S_OK)?;
    }
    let (r, mt) = qi(f, &IID_MULTITHREAD);
    c.hr(r, S_OK)?;
    c.eq(u64::from(u32_0(mt, 3)), 0)?; // GetMultithreadProtected
    let (r, unk) = qi(mt, &IID_IUNKNOWN);
    c.hr(r, S_OK)?;
    c.eq(unk as u64, f as u64)?;
    release(unk);
    release(mt);
    release(f);
    let mut f = null_mut();
    // SAFETY: valid arguments.
    unsafe { c.hr(D2D1CreateFactory(1, &IID_FACTORY, null(), &mut f), S_OK)? };
    let (r, mt) = qi(f, &IID_MULTITHREAD);
    c.hr(r, S_OK)?;
    c.eq(u64::from(u32_0(mt, 3)), 1)?;
    call0(mt, 4); // Enter
    call0(mt, 5); // Leave
    release(mt);
    let (mut x, mut y) = (0.0f32, 0.0f32);
    call2(f, F_GET_DESKTOP_DPI, &mut x as *mut f32, &mut y as *mut f32);
    c.ok(x > 0.0 && y > 0.0, u64::from(x.to_bits()))?;
    Ok(f)
}

fn matrices(c: &mut Checks) -> Result<(), u32> {
    section("matrices");
    // Wine's test_invert_matrix: exact results, signed zeros included.
    let table: [([f32; 6], [f32; 6], i32); 5] = [
        ([0.0; 6], [0.0; 6], 0),
        ([1.0, 2.0, 1.0, 2.0, 4.0, 8.0], [1.0, 2.0, 1.0, 2.0, 4.0, 8.0], 0),
        ([2.0, 0.0, 0.0, 2.0, 4.0, 8.0], [0.5, -0.0, -0.0, 0.5, -2.0, -4.0], 1),
        ([2.0, 1.0, 2.0, 2.0, 4.0, 8.0], [1.0, -0.5, -1.0, 1.0, 4.0, -6.0], 1),
        ([2.0, 1.0, 3.0, 1.0, 4.0, 8.0], [-1.0, 1.0, 3.0, -2.0, -20.0, 12.0], 1),
    ];
    for (input, want, invertible) in table {
        let mut mx = Matrix { m: input };
        // SAFETY: our matrices.
        unsafe {
            c.eq(D2D1InvertMatrix(&mut mx) as u64, invertible as u64)?;
            c.eq(D2D1IsMatrixInvertible(&Matrix { m: input }) as u64, invertible as u64)?;
        }
        for (got, want) in mx.m.iter().zip(want) {
            c.eq(u64::from(got.to_bits()), u64::from(want.to_bits()))?;
        }
    }
    // Wine's test_skew_matrix (within a few ulps).
    let skews: [(f32, f32, Point, [f32; 6]); 3] = [
        (45.0, 0.0, pt(0.0, 0.0), [1.0, 0.0, 1.0, 1.0, 0.0, 0.0]),
        (-45.0, 45.0, pt(0.1, 0.5), [1.0, 1.0, -1.0, 1.0, 0.5, -0.1]),
        (
            30.0,
            -60.0,
            pt(12.0, -5.0),
            [1.0, -1.732_050_9, 0.577_350_26, 1.0, 2.886_751_2, 20.784_61],
        ),
    ];
    for (ax, ay, center, want) in skews {
        let mut mx = Matrix { m: [0.0; 6] };
        // SAFETY: our matrix.
        unsafe { D2D1MakeSkewMatrix(ax, ay, center, &mut mx) };
        for (&got, want) in mx.m.iter().zip(want) {
            c.near(got, want, 1e-5 * want.abs().max(1.0))?;
        }
    }
    // A quarter turn about (10, 10): clockwise on the y-down screen.
    let mut mx = Matrix { m: [0.0; 6] };
    // SAFETY: our matrix.
    unsafe { D2D1MakeRotateMatrix(90.0, pt(10.0, 10.0), &mut mx) };
    let want = [0.0, 1.0, -1.0, 0.0, 20.0, 0.0];
    for (&got, want) in mx.m.iter().zip(want) {
        c.near(got, want, 1e-5)?;
    }
    Ok(())
}

/// The WIC target's properties and formats (test_wic_target_format).
fn wic_target(c: &mut Checks, f: Obj, wic: Obj) -> Result<(), u32> {
    section("WIC target");
    let cases: [(u32, u32, &Guid, Hr); 8] = [
        (0, ALPHA_PREMULTIPLIED, &PBGRA32, S_OK),
        (0, ALPHA_IGNORE, &BGR32, S_OK),
        (0, ALPHA_UNKNOWN, &PBGRA32, S_OK),
        (B8G8R8A8, ALPHA_UNKNOWN, &BGR32, S_OK),
        (R8G8B8A8, ALPHA_PREMULTIPLIED, &PBGRA32, E_INVALIDARG),
        (R8G8B8A8, ALPHA_UNKNOWN, &BGR32, E_INVALIDARG),
        (B8G8R8A8, ALPHA_PREMULTIPLIED, &BGR32, E_INVALIDARG),
        (B8G8R8A8, ALPHA_IGNORE, &PBGRA32, E_INVALIDARG),
    ];
    for (format, alpha, wic_format, want) in cases {
        let b = wic_bitmap(wic, 24, 16, wic_format);
        c.ok(!b.is_null(), 0)?;
        let mut p = props(format, alpha);
        p.dpi_x = 96.0;
        p.dpi_y = 96.0;
        let (r, rt) = obj2(f, F_CREATE_WIC_TARGET, b, &p as *const TargetProps);
        c.hr(r, want)?;
        if r == S_OK {
            let pf: PixelFormat = ret(rt, RT_GET_PIXEL_FORMAT);
            c.eq(pf.format.into(), B8G8R8A8.into())?;
            let want_alpha = if *wic_format == BGR32 { ALPHA_IGNORE } else { ALPHA_PREMULTIPLIED };
            c.eq(pf.alpha.into(), want_alpha.into())?;
            let size: SizeU = ret(rt, RT_GET_PIXEL_SIZE);
            c.eq(u64::from(size.w) << 32 | u64::from(size.h), 24 << 32 | 16)?;
            release(rt);
        }
        release(b);
    }
    // The defaults, DPI and size.
    let b = wic_bitmap(wic, 32, 16, &PBGRA32);
    let p = props(0, 0);
    let (r, rt) = obj2(f, F_CREATE_WIC_TARGET, b, &p as *const TargetProps);
    c.hr(r, S_OK)?;
    let (r, rt2) = qi(rt, &IID_RENDER_TARGET);
    c.hr(r, S_OK)?;
    c.eq(rt2 as u64, rt as u64)?;
    release(rt2);
    let d = dpi(rt);
    c.ok(d == (96.0, 96.0), u64::from(d.0.to_bits()))?;
    let mut mx = Matrix { m: [9.0; 6] };
    call1(rt, RT_GET_TRANSFORM, &mut mx as *mut Matrix);
    c.ok(mx == IDENTITY, 0)?;
    c.eq(u64::from(u32_0(rt, RT_GET_AA)), u64::from(PER_PRIMITIVE))?;
    // SetDpi (test_clip): one 0 or a negative value is ignored, 0, 0 is
    // 96; the size in DIPs follows, the pixel size does not.
    call2(rt, RT_SET_DPI, 48.0f32, 192.0f32);
    let s: SizeF = ret(rt, RT_GET_SIZE);
    c.ok(s.w == 64.0 && s.h == 8.0, u64::from(s.w.to_bits()))?;
    call2(rt, RT_SET_DPI, 0.0f32, 96.0f32);
    c.ok(dpi(rt) == (48.0, 192.0), 0)?;
    call2(rt, RT_SET_DPI, -10.0f32, 96.0f32);
    c.ok(dpi(rt) == (48.0, 192.0), 0)?;
    call2(rt, RT_SET_DPI, 0.0f32, 0.0f32);
    c.ok(dpi(rt) == (96.0, 96.0), 0)?;
    // EndDraw without BeginDraw.
    c.hr(end_draw(rt), D2DERR_WRONG_STATE)?;
    // Drawing outside BeginDraw: how the next frame ends.
    let brush = solid(rt, RED);
    fill_rect(rt, rc(0.0, 0.0, 4.0, 4.0), brush);
    call0(rt, RT_BEGIN);
    info("EndDraw after a draw outside BeginDraw", end_draw(rt) as u32 as u64);
    call0(rt, RT_BEGIN);
    c.hr(end_draw(rt), S_OK)?;
    release(brush);
    release(rt);
    release(b);
    Ok(())
}

/// Shapes, transforms and clips on a WIC target.
const RT_DRAW_TEXT: usize = 27;
const RT_DRAW_TEXT_LAYOUT: usize = 28;
const RT_DRAW_GLYPH_RUN: usize = 29;

/// IDWriteFactory, which the text section asks dwrite for.
const IID_TEXT_FACTORY: Guid =
    guid(0xb859ee5a, 0xd838, 0x4b5b, [0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48]);

/// DWRITE_TEXT_RANGE.
#[repr(C)]
#[derive(Clone, Copy)]
struct Range {
    start: u32,
    length: u32,
}

/// DWRITE_GLYPH_OFFSET.
#[repr(C)]
#[derive(Clone, Copy)]
struct GlyphOffset {
    advance: f32,
    ascender: f32,
}

/// DWRITE_GLYPH_RUN.
#[repr(C)]
struct GlyphRun {
    face: Obj,
    em: f32,
    glyphs: u32,
    indices: *const u16,
    advances: *const f32,
    offsets: *const GlyphOffset,
    sideways: i32,
    bidi: u32,
}

/// What a canvas has drawn on it: how many pixels are not white, and
/// the box they are in (empty where there are none).
#[derive(Clone, Copy)]
struct Ink {
    n: u32,
    left: u32,
    top: u32,
    right: u32,
    bottom: u32,
}

fn ink(cv: &Canvas, w: u32, h: u32) -> Ink {
    let mut k = Ink { n: 0, left: w, top: h, right: 0, bottom: 0 };
    for y in 0..h {
        for x in 0..w {
            if cv.at(x, y) != 0xffff_ffff {
                k.n += 1;
                k.left = k.left.min(x);
                k.top = k.top.min(y);
                k.right = k.right.max(x + 1);
                k.bottom = k.bottom.max(y + 1);
            }
        }
    }
    k
}

/// The widest unbroken row of ink, which an underline leaves and glyphs
/// do not.
fn widest_row(cv: &Canvas, w: u32, h: u32) -> u32 {
    let mut best = 0;
    for y in 0..h {
        let mut run = 0;
        for x in 0..w {
            if cv.at(x, y) == 0xffff_ffff {
                run = 0;
            } else {
                run += 1;
                best = best.max(run);
            }
        }
    }
    best
}

/// Text. Direct2D is where a layout becomes pixels, and what any
/// rasterizer must give is what is checked here: the ink of a layout is
/// inside the box the layout was drawn into, it moves with the origin,
/// a clip cuts it, text of no characters leaves none, DrawText over a
/// format inks exactly where a layout of the same text does, an
/// underline adds one unbroken row as wide as the text, and a glyph run
/// drawn on its own inks under its own baseline. The glyph shapes are
/// the font's and differ between systems, so none of them is written
/// down.
fn text(c: &mut Checks, f: Obj, wic: Obj) -> Result<(), u32> {
    section("text");
    const W: u32 = 64;
    const H: u32 = 28;
    let mut dw: Obj = null_mut();
    // SAFETY: DWriteCreateFactory's arguments; DWRITE_FACTORY_TYPE_SHARED.
    c.hr(unsafe { DWriteCreateFactory(0, &IID_TEXT_FACTORY, &mut dw) }, S_OK)?;
    c.ok(!dw.is_null(), 0)?;

    let fb = wide::<8>("Arial");
    let family = fb.as_ptr();
    let lb = wide::<8>("en-us");
    let locale = lb.as_ptr();
    let tb = wide::<4>("Hi");
    let hi = tb.as_ptr();

    type MakeFormat =
        extern "system" fn(Obj, *const u16, Obj, u32, u32, u32, f32, *const u16, *mut Obj) -> Hr;
    type MakeLayout = extern "system" fn(Obj, *const u16, u32, Obj, f32, f32, *mut Obj) -> Hr;
    // SAFETY: the factory's slots, as IDWriteFactory documents them.
    let make_format: MakeFormat = unsafe { m(dw, 15) };
    // SAFETY: as above.
    let make_layout: MakeLayout = unsafe { m(dw, 18) };
    let mut format: Obj = null_mut();
    c.hr(make_format(dw, family, null_mut(), 400, 0, 5, 16.0, locale, &mut format), S_OK)?;

    let layout_of = |text: *const u16, len: u32| {
        let mut o: Obj = null_mut();
        let r = make_layout(dw, text, len, format, 60.0, 24.0, &mut o);
        (r, o)
    };

    // The layout drawn at (4, 2).
    let (r, layout) = layout_of(hi, 2);
    c.hr(r, S_OK)?;
    let cv = Canvas::new(f, wic, W, H, ALIASED);
    let black = solid(cv.rt, BLACK);
    // SAFETY: the target's DrawTextLayout.
    let dtl: extern "system" fn(Obj, Point, Obj, Obj, u32) =
        unsafe { m(cv.rt, RT_DRAW_TEXT_LAYOUT) };
    dtl(cv.rt, pt(4.0, 2.0), layout, black, 0);
    c.hr(cv.end(), S_OK)?;
    let first = ink(&cv, W, H);
    info("text ink", first.n.into());
    info("text left", first.left.into());
    info("text top", first.top.into());
    info("text right", first.right.into());
    info("text bottom", first.bottom.into());
    c.ok(first.n > 0, first.n.into())?;
    c.ok(first.left >= 4, first.left.into())?;
    c.ok(first.top >= 2, first.top.into())?;
    c.ok(first.bottom <= 2 + 24, first.bottom.into())?;
    c.ok(first.right <= 4 + 60, first.right.into())?;
    release(black);
    drop(cv);

    // The same layout 20 further along and 4 further down: the ink
    // moves with it and nothing else changes.
    let cv = Canvas::new(f, wic, W, H, ALIASED);
    let black = solid(cv.rt, BLACK);
    // SAFETY: as above.
    let dtl: extern "system" fn(Obj, Point, Obj, Obj, u32) =
        unsafe { m(cv.rt, RT_DRAW_TEXT_LAYOUT) };
    dtl(cv.rt, pt(24.0, 6.0), layout, black, 0);
    c.hr(cv.end(), S_OK)?;
    let moved = ink(&cv, W, H);
    c.eq(moved.n.into(), first.n.into())?;
    c.eq(moved.left.into(), (first.left + 20).into())?;
    c.eq(moved.top.into(), (first.top + 4).into())?;
    release(black);
    drop(cv);

    // A clip cuts the ink and leaves the rest of the target alone.
    let cv = Canvas::new(f, wic, W, H, ALIASED);
    let black = solid(cv.rt, BLACK);
    let clip = rc(0.0, 0.0, f32::from(first.left as u16 + 2), f32::from(H as u16));
    call2(cv.rt, RT_PUSH_CLIP, &clip as *const RectF, ALIASED);
    // SAFETY: as above.
    let dtl: extern "system" fn(Obj, Point, Obj, Obj, u32) =
        unsafe { m(cv.rt, RT_DRAW_TEXT_LAYOUT) };
    dtl(cv.rt, pt(4.0, 2.0), layout, black, 0);
    call0(cv.rt, RT_POP_CLIP);
    c.hr(cv.end(), S_OK)?;
    let clipped = ink(&cv, W, H);
    c.ok(clipped.n > 0 && clipped.n < first.n, clipped.n.into())?;
    c.ok(clipped.right <= first.left + 2, clipped.right.into())?;
    release(black);
    drop(cv);

    // Text of no characters leaves no ink at all.
    let (r, empty) = layout_of(hi, 0);
    c.hr(r, S_OK)?;
    let cv = Canvas::new(f, wic, W, H, ALIASED);
    let black = solid(cv.rt, BLACK);
    // SAFETY: as above.
    let dtl: extern "system" fn(Obj, Point, Obj, Obj, u32) =
        unsafe { m(cv.rt, RT_DRAW_TEXT_LAYOUT) };
    dtl(cv.rt, pt(4.0, 2.0), empty, black, 0);
    c.hr(cv.end(), S_OK)?;
    c.eq(ink(&cv, W, H).n.into(), 0)?;
    release(black);
    drop(cv);
    release(empty);

    // DrawText lays the text out itself and draws the same ink.
    let cv = Canvas::new(f, wic, W, H, ALIASED);
    let black = solid(cv.rt, BLACK);
    let box_ = rc(4.0, 2.0, 64.0, 26.0);
    let dt: extern "system" fn(Obj, *const u16, u32, Obj, *const RectF, Obj, u32, u32) =
        // SAFETY: ID2D1RenderTarget::DrawText.
        unsafe { m(cv.rt, RT_DRAW_TEXT) };
    dt(cv.rt, hi, 2, format, &box_, black, 0, 0);
    c.hr(cv.end(), S_OK)?;
    let drawn = ink(&cv, W, H);
    c.eq(drawn.n.into(), first.n.into())?;
    c.eq(drawn.left.into(), first.left.into())?;
    c.eq(drawn.top.into(), first.top.into())?;
    release(black);
    drop(cv);

    // An underline is a row of its own, unbroken and as wide as the
    // text, which the glyphs alone never leave.
    let (r, underlined) = layout_of(hi, 2);
    c.hr(r, S_OK)?;
    let set_underline: extern "system" fn(Obj, i32, Range) -> Hr =
        // SAFETY: IDWriteTextLayout::SetUnderline.
        unsafe { m(underlined, 37) };
    c.hr(set_underline(underlined, 1, Range { start: 0, length: 2 }), S_OK)?;
    let cv = Canvas::new(f, wic, W, H, ALIASED);
    let black = solid(cv.rt, BLACK);
    // SAFETY: as above.
    let dtl: extern "system" fn(Obj, Point, Obj, Obj, u32) =
        unsafe { m(cv.rt, RT_DRAW_TEXT_LAYOUT) };
    dtl(cv.rt, pt(4.0, 2.0), underlined, black, 0);
    c.hr(cv.end(), S_OK)?;
    let lined = ink(&cv, W, H);
    let row = widest_row(&cv, W, H);
    info("underline row", row.into());
    c.ok(lined.n > first.n, lined.n.into())?;
    c.ok(row >= first.right - first.left - 2, row.into())?;
    release(black);
    drop(cv);
    release(underlined);
    release(layout);

    // A glyph run drawn on its own: the face's own glyphs for "Hi",
    // under the baseline the call names.
    let mut collection: Obj = null_mut();
    let get_collection: extern "system" fn(Obj, *mut Obj, i32) -> Hr =
        // SAFETY: IDWriteFactory::GetSystemFontCollection.
        unsafe { m(dw, 3) };
    c.hr(get_collection(dw, &mut collection, 0), S_OK)?;
    let (mut index, mut exists) = (0u32, 0i32);
    let find: extern "system" fn(Obj, *const u16, *mut u32, *mut i32) -> Hr =
        // SAFETY: IDWriteFontCollection::FindFamilyName.
        unsafe { m(collection, 5) };
    c.hr(find(collection, family, &mut index, &mut exists), S_OK)?;
    let mut fam: Obj = null_mut();
    let get_family: extern "system" fn(Obj, u32, *mut Obj) -> Hr =
        // SAFETY: IDWriteFontCollection::GetFontFamily.
        unsafe { m(collection, 4) };
    c.hr(get_family(collection, if exists != 0 { index } else { 0 }, &mut fam), S_OK)?;
    let mut font: Obj = null_mut();
    let first_font: extern "system" fn(Obj, u32, u32, u32, *mut Obj) -> Hr =
        // SAFETY: IDWriteFontFamily::GetFirstMatchingFont.
        unsafe { m(fam, 7) };
    c.hr(first_font(fam, 400, 5, 0, &mut font), S_OK)?;
    let mut face: Obj = null_mut();
    let make_face: extern "system" fn(Obj, *mut Obj) -> Hr =
        // SAFETY: IDWriteFont::CreateFontFace.
        unsafe { m(font, 13) };
    c.hr(make_face(font, &mut face), S_OK)?;
    let codes = [u32::from(b'H'), u32::from(b'i')];
    let mut glyphs = [0u16; 2];
    let indices: extern "system" fn(Obj, *const u32, u32, *mut u16) -> Hr =
        // SAFETY: IDWriteFontFace::GetGlyphIndices.
        unsafe { m(face, 11) };
    c.hr(indices(face, codes.as_ptr(), 2, glyphs.as_mut_ptr()), S_OK)?;
    let advances = [10.0f32, 10.0];
    let offsets = [GlyphOffset { advance: 0.0, ascender: 0.0 }; 2];
    let run = GlyphRun {
        face,
        em: 16.0,
        glyphs: 2,
        indices: glyphs.as_ptr(),
        advances: advances.as_ptr(),
        offsets: offsets.as_ptr(),
        sideways: 0,
        bidi: 0,
    };
    let cv = Canvas::new(f, wic, W, H, ALIASED);
    let black = solid(cv.rt, BLACK);
    let dgr: extern "system" fn(Obj, Point, *const GlyphRun, Obj, u32) =
        // SAFETY: ID2D1RenderTarget::DrawGlyphRun.
        unsafe { m(cv.rt, RT_DRAW_GLYPH_RUN) };
    dgr(cv.rt, pt(4.0, 20.0), &run, black, 0);
    c.hr(cv.end(), S_OK)?;
    let glyph_ink = ink(&cv, W, H);
    info("glyph run ink", glyph_ink.n.into());
    c.ok(glyph_ink.n > 0, glyph_ink.n.into())?;
    // Its baseline is at y = 20, so the ink of these two letters is
    // above it and to the right of x = 4.
    c.ok(glyph_ink.bottom <= 21, glyph_ink.bottom.into())?;
    c.ok(glyph_ink.left >= 4, glyph_ink.left.into())?;
    release(black);
    drop(cv);

    for o in [face, font, fam, collection, format, dw] {
        release(o);
    }
    Ok(())
}

fn drawing(c: &mut Checks, f: Obj, wic: Obj) -> Result<(), u32> {
    section("drawing");
    let cv = Canvas::new(f, wic, 32, 32, ALIASED);
    let rt = cv.rt;
    let red = solid(rt, RED);
    let black = solid(rt, BLACK);
    fill_rect(rt, rc(2.0, 2.0, 10.0, 10.0), red);
    // Through a transform.
    let t = translate(16.0, 0.0);
    call1(rt, RT_SET_TRANSFORM, &t as *const Matrix);
    fill_rect(rt, rc(0.0, 2.0, 4.0, 6.0), black);
    call1(rt, RT_SET_TRANSFORM, &IDENTITY as *const Matrix);
    // A clip: only its part of the rectangle.
    let clip = rc(24.0, 0.0, 28.0, 4.0);
    call2(rt, RT_PUSH_CLIP, &clip as *const RectF, ALIASED);
    fill_rect(rt, rc(22.0, 0.0, 32.0, 8.0), red);
    call0(rt, RT_POP_CLIP);
    // Clear inside a clip.
    let clip = rc(28.0, 28.0, 32.0, 32.0);
    call2(rt, RT_PUSH_CLIP, &clip as *const RectF, ALIASED);
    clear(rt, BLACK);
    call0(rt, RT_POP_CLIP);
    // A line 2 wide along y = 20 (rows 19 and 20), flat caps.
    draw_line(rt, pt(2.0, 20.0), pt(14.0, 20.0), black, 2.0);
    // A rectangle outline 1 wide on half-pixel edges.
    let r = rc(2.5, 24.5, 9.5, 29.5);
    let f2: extern "system" fn(Obj, *const RectF, Obj, f32, Obj) =
        unsafe { m(rt, RT_DRAW_RECTANGLE) };
    f2(rt, &r, black, 1.0, null_mut());
    // An ellipse.
    let e = Ellipse { c: pt(20.0, 24.0), rx: 4.0, ry: 4.0 };
    call2(rt, RT_FILL_ELLIPSE, &e as *const Ellipse, red);
    c.hr(cv.end(), S_OK)?;
    let (r_, w_, k_) = (0xffff_0000, 0xffff_ffff, 0xff00_0000);
    c.px(cv.at(1, 1), w_)?;
    c.px(cv.at(2, 2), r_)?;
    c.px(cv.at(9, 9), r_)?;
    c.px(cv.at(10, 9), w_)?;
    c.px(cv.at(16, 2), k_)?;
    c.px(cv.at(19, 5), k_)?;
    c.px(cv.at(20, 2), w_)?;
    c.px(cv.at(15, 2), w_)?;
    c.px(cv.at(24, 0), r_)?;
    c.px(cv.at(27, 3), r_)?;
    c.px(cv.at(23, 1), w_)?;
    c.px(cv.at(28, 1), w_)?;
    c.px(cv.at(25, 5), w_)?;
    c.px(cv.at(28, 28), k_)?;
    c.px(cv.at(31, 31), k_)?;
    c.px(cv.at(27, 31), w_)?;
    c.px(cv.at(5, 19), k_)?;
    c.px(cv.at(5, 20), k_)?;
    c.px(cv.at(5, 18), w_)?;
    c.px(cv.at(5, 21), w_)?;
    c.px(cv.at(1, 20), w_)?;
    c.px(cv.at(14, 20), w_)?;
    c.px(cv.at(5, 24), k_)?;
    c.px(cv.at(2, 26), k_)?;
    c.px(cv.at(9, 26), k_)?;
    c.px(cv.at(5, 29), k_)?;
    c.px(cv.at(5, 26), w_)?;
    c.px(cv.at(5, 30), w_)?;
    c.px(cv.at(20, 24), r_)?;
    c.px(cv.at(17, 21), r_)?; // centre (17.5, 21.5): inside the circle
    c.px(cv.at(16, 20), w_)?; // centre (16.5, 20.5): outside
    release(red);
    release(black);
    drop(cv);

    // Antialiased: a half-covered column, a rounded rectangle, opacity.
    let cv = Canvas::new(f, wic, 16, 16, PER_PRIMITIVE);
    let rt = cv.rt;
    let blue = solid(rt, BLUE);
    fill_rect(rt, rc(2.5, 2.0, 4.5, 6.0), blue);
    let rr = RoundedRect { r: rc(6.0, 2.0, 14.0, 10.0), rx: 3.0, ry: 3.0 };
    call2(rt, RT_FILL_ROUNDED, &rr as *const RoundedRect, blue);
    let half_red = solid(rt, color(1.0, 0.0, 0.0, 0.5));
    fill_rect(rt, rc(0.0, 12.0, 16.0, 16.0), half_red);
    c.hr(cv.end(), S_OK)?;
    let px = cv.at(3, 3);
    c.px(px, 0xff00_00ff)?;
    // Half the pixel blue over white: blue full, red and green half.
    let px = cv.at(2, 3);
    info("half-covered pixel", px.into());
    c.ok(channel(px, 0) == 255 && (112..=144).contains(&channel(px, 16)), px.into())?;
    c.px(cv.at(10, 6), 0xff00_00ff)?;
    // The rounded corner leaves the rectangle's corner pixel mostly white.
    c.ok(channel(cv.at(6, 2), 16) > 100, cv.at(6, 2).into())?;
    // Red at half opacity over white: red full, green and blue half.
    let px = cv.at(8, 14);
    c.ok(
        channel(px, 16) == 255 && (126..=129).contains(&channel(px, 8)) && channel(px, 24) == 255,
        px.into(),
    )?;
    release(blue);
    release(half_red);
    Ok(())
}

/// Gradients, a bitmap brush and DrawBitmap.
fn paints(c: &mut Checks, f: Obj, wic: Obj) -> Result<(), u32> {
    section("paints");
    let cv = Canvas::new(f, wic, 32, 32, ALIASED);
    let rt = cv.rt;
    let stops = [Stop { pos: 0.0, c: RED }, Stop { pos: 1.0, c: BLUE }];
    let mut coll = null_mut();
    let fs: extern "system" fn(Obj, *const Stop, u32, u32, u32, *mut Obj) -> Hr =
        unsafe { m(rt, RT_CREATE_STOPS) };
    c.hr(fs(rt, stops.as_ptr(), 2, 0, 0, &mut coll), S_OK)?;
    c.eq(u32_0(coll, 4).into(), 2)?; // GetGradientStopCount
    let line = [pt(0.0, 0.0), pt(32.0, 0.0)];
    let (r, linear) = obj3(rt, RT_CREATE_LINEAR, &line as *const [Point; 2], null::<u8>(), coll);
    c.hr(r, S_OK)?;
    fill_rect(rt, rc(0.0, 0.0, 32.0, 4.0), linear);
    let radial_props = [pt(16.0, 16.0), pt(0.0, 0.0), pt(8.0, 8.0)];
    let white_black = [Stop { pos: 0.0, c: WHITE }, Stop { pos: 1.0, c: BLACK }];
    let mut coll2 = null_mut();
    c.hr(fs(rt, white_black.as_ptr(), 2, 0, 0, &mut coll2), S_OK)?;
    let (r, radial) =
        obj3(rt, RT_CREATE_RADIAL, &radial_props as *const [Point; 3], null::<u8>(), coll2);
    c.hr(r, S_OK)?;
    fill_rect(rt, rc(4.0, 4.0, 28.0, 28.0), radial);
    c.hr(cv.end(), S_OK)?;
    let left = cv.at(0, 1);
    let right = cv.at(31, 1);
    let mid = cv.at(16, 1);
    c.ok(channel(left, 16) >= 240 && channel(left, 0) <= 15, left.into())?;
    c.ok(channel(right, 0) >= 240 && channel(right, 16) <= 15, right.into())?;
    let sum = channel(mid, 16) + channel(mid, 0);
    c.ok((100..=156).contains(&channel(mid, 16)) && (245..=265).contains(&sum), mid.into())?;
    info("linear gradient's middle", mid.into());
    // The pixel at the centre: its own centre 0.7 from the gradient's (t
    // about 0.09).
    let centre = cv.at(16, 16);
    c.ok(channel(centre, 8) >= 220, centre.into())?;
    let edge = cv.at(16, 26); // 10.5 from the centre: past the radius
    c.px(edge, 0xff00_0000)?;
    let between = cv.at(20, 16); // 4.5 from the centre: grey
    c.ok((90..=170).contains(&channel(between, 8)), between.into())?;
    release(linear);
    release(radial);
    release(coll);
    release(coll2);
    drop(cv);

    // A 2 x 2 bitmap: red, green / blue, white.
    let cv = Canvas::new(f, wic, 32, 32, ALIASED);
    let rt = cv.rt;
    let pixels: [u8; 16] = [0, 0, 255, 255, 0, 255, 0, 255, 255, 0, 0, 255, 255, 255, 255, 255];
    let bp = BitmapProps {
        format: PixelFormat { format: B8G8R8A8, alpha: ALPHA_PREMULTIPLIED },
        dpi_x: 96.0,
        dpi_y: 96.0,
    };
    let mut bitmap = null_mut();
    let fb: extern "system" fn(Obj, SizeU, *const u8, u32, *const BitmapProps, *mut Obj) -> Hr =
        unsafe { m(rt, RT_CREATE_BITMAP) };
    c.hr(fb(rt, SizeU { w: 2, h: 2 }, pixels.as_ptr(), 8, &bp, &mut bitmap), S_OK)?;
    let s: SizeU = ret(bitmap, 5);
    c.eq(u64::from(s.w) << 32 | u64::from(s.h), 2 << 32 | 2)?;
    // Wrapped in both directions, nearest neighbour.
    let bbp: [u32; 3] = [1, 1, 0];
    let (r, bb) = obj3(rt, RT_CREATE_BITMAP_BRUSH, bitmap, &bbp as *const [u32; 3], null::<u8>());
    c.hr(r, S_OK)?;
    fill_rect(rt, rc(0.0, 0.0, 8.0, 8.0), bb);
    // DrawBitmap: twice the size at (10, 10).
    let dst = rc(10.0, 10.0, 14.0, 14.0);
    let fd: extern "system" fn(Obj, Obj, *const RectF, f32, u32, *const RectF) =
        unsafe { m(rt, RT_DRAW_BITMAP) };
    fd(rt, bitmap, &dst, 1.0, 0, null());
    // From a WIC bitmap: one 2 x 1 PBGRA (green, half-transparent black).
    let wb = wic_from_memory(wic, 2, 1, &PBGRA32, &[0, 255, 0, 255, 0, 0, 0, 128]);
    let (r, from_wic) = obj2(rt, RT_CREATE_BITMAP_FROM_WIC, wb, null::<u8>());
    c.hr(r, S_OK)?;
    let pf: PixelFormat = ret(from_wic, 6);
    c.eq(
        u64::from(pf.format) << 32 | u64::from(pf.alpha),
        u64::from(B8G8R8A8) << 32 | u64::from(ALPHA_PREMULTIPLIED),
    )?;
    let dst = rc(20.0, 20.0, 22.0, 21.0);
    fd(rt, from_wic, &dst, 1.0, 0, null());
    let straight = wic_from_memory(wic, 1, 1, &BGRA32, &[0, 0, 255, 255]);
    let (r, b2) = obj2(rt, RT_CREATE_BITMAP_FROM_WIC, straight, null::<u8>());
    info("CreateBitmapFromWicBitmap(32bppBGRA)", r as u32 as u64);
    if r == S_OK {
        release(b2);
    }
    c.hr(cv.end(), S_OK)?;
    c.px(cv.at(0, 0), 0xffff_0000)?;
    c.px(cv.at(1, 0), 0xff00_ff00)?;
    c.px(cv.at(2, 0), 0xffff_0000)?;
    c.px(cv.at(1, 1), 0xffff_ffff)?;
    c.px(cv.at(0, 3), 0xff00_00ff)?;
    c.px(cv.at(10, 10), 0xffff_0000)?;
    c.px(cv.at(11, 11), 0xffff_0000)?;
    c.px(cv.at(12, 10), 0xff00_ff00)?;
    c.px(cv.at(10, 12), 0xff00_00ff)?;
    c.px(cv.at(13, 13), 0xffff_ffff)?;
    c.px(cv.at(14, 13), 0xffff_ffff)?;
    c.px(cv.at(20, 20), 0xff00_ff00)?;
    // Premultiplied black at alpha 128 over white: 127.
    let px = cv.at(21, 20);
    c.ok(channel(px, 24) == 255 && (126..=128).contains(&channel(px, 0)), px.into())?;
    release(bb);
    release(bitmap);
    release(from_wic);
    release(wb);
    release(straight);
    Ok(())
}

/// Drawing state blocks, and a render target's state saved into one and
/// restored from it. The rendering parameters a block carries are a real
/// IDWriteRenderingParams (dwrite's own answers are `dwrite_test`'s).
fn state_blocks(c: &mut Checks, f: Obj, wic: Obj) -> Result<(), u32> {
    section("state blocks");
    // A block made with no description and no parameters: the state a
    // fresh render target draws with.
    let (hr, b) = obj2(f, F_CREATE_STATE_BLOCK, null::<StateDesc>(), null_mut::<c_void>());
    c.hr(hr, S_OK)?;
    c.ok(!b.is_null(), 0)?;
    let d = desc1_of(b, SB_GET_DESC1);
    c.eq(u64::from(d.base.antialias), u64::from(PER_PRIMITIVE))?;
    c.eq(u64::from(d.base.text_antialias), 0)?;
    c.eq(d.base.tag1 | d.base.tag2, 0)?;
    c.ok(d.base.transform == IDENTITY, u64::from(d.base.transform.m[0].to_bits()))?;
    c.eq(u64::from(d.primitive_blend), 0)?;
    c.eq(u64::from(d.unit_mode), 0)?;
    c.ok(out_obj(b, SB_GET_PARAMS).is_null(), 0)?;
    // One object, three interfaces, and its factory.
    c.hr(qi(b, &IID_RESOURCE).0, S_OK)?;
    c.hr(qi(b, &IID_STATE_BLOCK).0, S_OK)?;
    let (hr, b1) = qi(b, &IID_STATE_BLOCK1);
    c.hr(hr, S_OK)?;
    c.eq(b1 as u64, b as u64)?;
    release(b1);
    let fac = out_obj(b, SB_GET_FACTORY);
    c.eq(fac as u64, f as u64)?;
    release(fac);
    // A 1.0 description written and read back; the primitive blend and
    // the unit mode are not part of it.
    let want = StateDesc {
        antialias: ALIASED,
        text_antialias: 2,
        tag1: 7,
        tag2: 9,
        transform: Matrix { m: [2.0, 0.0, 0.0, 3.0, 4.0, 5.0] },
    };
    call1(b, SB_SET_DESC, &want as *const StateDesc);
    c.ok(desc_of(b, SB_GET_DESC) == want, 0)?;
    let d = desc1_of(b, SB_GET_DESC1);
    c.eq(u64::from(d.primitive_blend) | u64::from(d.unit_mode), 0)?;
    // The rendering parameters a block carries.
    let mut dw = null_mut();
    // SAFETY: valid arguments (DWRITE_FACTORY_TYPE_SHARED).
    unsafe { c.hr(DWriteCreateFactory(0, &IID_DWRITE_FACTORY, &mut dw), S_OK)? };
    let (hr, params) = obj0(dw, DW_CREATE_PARAMS);
    c.hr(hr, S_OK)?;
    c.ok(!params.is_null(), 0)?;
    call1(b, SB_SET_PARAMS, params);
    let got = out_obj(b, SB_GET_PARAMS);
    c.eq(got as u64, params as u64)?;
    release(got);
    call1(b, SB_SET_PARAMS, null_mut::<c_void>());
    c.ok(out_obj(b, SB_GET_PARAMS).is_null(), 0)?;
    release(b);
    // ID2D1Factory1's block: the description with the primitive blend
    // and the unit mode, and parameters given at the start.
    let (hr, f1) = qi(f, &IID_FACTORY1);
    c.hr(hr, S_OK)?;
    let want1 = StateDesc1 {
        base: StateDesc {
            antialias: ALIASED,
            text_antialias: 1,
            tag1: 3,
            tag2: 4,
            transform: translate(6.0, 7.0),
        },
        primitive_blend: 1,
        unit_mode: 1,
    };
    let (hr, b) = obj2(f1, F1_CREATE_STATE_BLOCK, &want1 as *const StateDesc1, params);
    c.hr(hr, S_OK)?;
    c.ok(desc1_of(b, SB_GET_DESC1) == want1, 0)?;
    c.ok(desc_of(b, SB_GET_DESC) == want1.base, 0)?;
    let got = out_obj(b, SB_GET_PARAMS);
    c.eq(got as u64, params as u64)?;
    release(got);
    c.hr(qi(b, &IID_STATE_BLOCK).0, S_OK)?;
    // The 1.1 SetDescription takes the whole description.
    let other1 = StateDesc1 {
        base: StateDesc {
            antialias: PER_PRIMITIVE,
            text_antialias: 2,
            tag1: 8,
            tag2: 9,
            transform: translate(1.0, 2.0),
        },
        primitive_blend: 1,
        unit_mode: 1,
    };
    call1(b, SB_SET_DESC1, &other1 as *const StateDesc1);
    c.ok(desc1_of(b, SB_GET_DESC1) == other1, 0)?;
    // A 1.0 description over it leaves the blend and the unit mode.
    call1(b, SB_SET_DESC, &want as *const StateDesc);
    let d = desc1_of(b, SB_GET_DESC1);
    c.eq(u64::from(d.primitive_blend), 1)?;
    c.eq(u64::from(d.unit_mode), 1)?;
    release(b);
    release(f1);
    // A target's state saved into a block and restored from it.
    let cv = Canvas::new(f, wic, 4, 4, PER_PRIMITIVE);
    let mine = Matrix { m: [2.0, 0.0, 0.0, 2.0, 10.0, 20.0] };
    call1(cv.rt, RT_SET_TRANSFORM, &mine as *const Matrix);
    call1(cv.rt, RT_SET_AA, ALIASED);
    call1(cv.rt, RT_SET_TEXT_AA, 1u32);
    call2(cv.rt, RT_SET_TAGS, 11u64, 22u64);
    call1(cv.rt, RT_SET_TEXT_PARAMS, params);
    let (hr, saved) = obj2(f, F_CREATE_STATE_BLOCK, null::<StateDesc>(), null_mut::<c_void>());
    c.hr(hr, S_OK)?;
    call1(cv.rt, RT_SAVE_STATE, saved);
    let d = desc_of(saved, SB_GET_DESC);
    c.ok(d.transform == mine, u64::from(d.transform.m[4].to_bits()))?;
    c.eq(u64::from(d.antialias), u64::from(ALIASED))?;
    c.eq(u64::from(d.text_antialias), 1)?;
    c.eq(d.tag1, 11)?;
    c.eq(d.tag2, 22)?;
    let got = out_obj(saved, SB_GET_PARAMS);
    c.eq(got as u64, params as u64)?;
    release(got);
    // Everything changed, then the block restored over it.
    call1(cv.rt, RT_SET_TRANSFORM, &IDENTITY as *const Matrix);
    call1(cv.rt, RT_SET_AA, PER_PRIMITIVE);
    call1(cv.rt, RT_SET_TEXT_AA, 3u32);
    call2(cv.rt, RT_SET_TAGS, 0u64, 0u64);
    call1(cv.rt, RT_SET_TEXT_PARAMS, null_mut::<c_void>());
    call1(cv.rt, RT_RESTORE_STATE, saved);
    let mut back = Matrix { m: [9.0; 6] };
    call1(cv.rt, RT_GET_TRANSFORM, &mut back as *mut Matrix);
    c.ok(back == mine, u64::from(back.m[4].to_bits()))?;
    c.eq(u64::from(u32_0(cv.rt, RT_GET_AA)), u64::from(ALIASED))?;
    c.eq(u64::from(u32_0(cv.rt, RT_GET_TEXT_AA)), 1)?;
    let (mut t1, mut t2) = (0u64, 0u64);
    call2(cv.rt, RT_GET_TAGS, &mut t1 as *mut u64, &mut t2 as *mut u64);
    c.eq(t1, 11)?;
    c.eq(t2, 22)?;
    let got = out_obj(cv.rt, RT_GET_TEXT_PARAMS);
    c.eq(got as u64, params as u64)?;
    release(got);
    // A block the target never saved into: the state it was made with,
    // its NULL parameters included.
    let plain = StateDesc {
        antialias: PER_PRIMITIVE,
        text_antialias: 0,
        tag1: 5,
        tag2: 6,
        transform: translate(3.0, 4.0),
    };
    call1(saved, SB_SET_DESC, &plain as *const StateDesc);
    call1(saved, SB_SET_PARAMS, null_mut::<c_void>());
    call1(cv.rt, RT_RESTORE_STATE, saved);
    call1(cv.rt, RT_GET_TRANSFORM, &mut back as *mut Matrix);
    c.ok(back == translate(3.0, 4.0), u64::from(back.m[4].to_bits()))?;
    c.eq(u64::from(u32_0(cv.rt, RT_GET_AA)), u64::from(PER_PRIMITIVE))?;
    call2(cv.rt, RT_GET_TAGS, &mut t1 as *mut u64, &mut t2 as *mut u64);
    c.eq(t1, 5)?;
    c.eq(t2, 6)?;
    c.ok(out_obj(cv.rt, RT_GET_TEXT_PARAMS).is_null(), 0)?;
    release(saved);
    c.hr(cv.end(), S_OK)?;
    release(params);
    release(dw);
    Ok(())
}

fn brushes(c: &mut Checks, f: Obj, wic: Obj) -> Result<(), u32> {
    section("brushes");
    let cv = Canvas::new(f, wic, 4, 4, ALIASED);
    let want = color(0.5, 0.25, 0.75, 0.5);
    let b = solid(cv.rt, want);
    let got: ColorF = ret(b, 9);
    c.ok(got == want, u64::from(got.r.to_bits()))?;
    let op: extern "system" fn(Obj) -> f32 = unsafe { m(b, 6) };
    c.ok(op(b) == 1.0, 0)?;
    let mut mx = Matrix { m: [5.0; 6] };
    call1(b, 7, &mut mx as *mut Matrix);
    c.ok(mx == IDENTITY, 0)?;
    // GetFactory: the target's factory.
    let mut fac = null_mut();
    call1(b, 3, &mut fac as *mut Obj);
    c.eq(fac as u64, f as u64)?;
    release(fac);
    release(b);
    c.hr(cv.end(), S_OK)?;
    Ok(())
}

fn path(f: Obj, figs: &[(&[Point], bool)], winding: bool) -> Obj {
    let (_, g) = obj0(f, F_CREATE_PATH_GEOMETRY);
    let (_, sink) = obj0(g, 17);
    call1(sink, 3, u32::from(winding)); // SetFillMode
    for (pts, closed) in figs {
        call2(sink, 5, pts[0], 0u32); // BeginFigure, filled
        call2(sink, 6, pts[1..].as_ptr(), (pts.len() - 1) as u32); // AddLines
        call1(sink, 8, u32::from(*closed)); // EndFigure
    }
    hr0(sink, 9); // Close
    release(sink);
    g
}

/// ID2D1Geometry::GetBounds through `mat` (null: no transform).
fn get_bounds(g: Obj, mat: *const Matrix) -> (Hr, RectF) {
    let mut r = RectF::default();
    let f: extern "system" fn(Obj, *const Matrix, *mut RectF) -> Hr = unsafe { m(g, 4) };
    (f(g, mat, &mut r), r)
}

/// ID2D1Geometry::GetWidenedBounds for a stroke `width` wide in `style`
/// (null: the default style) through `mat`.
fn widened(g: Obj, width: f32, style: Obj, mat: *const Matrix) -> (Hr, RectF) {
    let mut r = RectF::default();
    let f: extern "system" fn(Obj, f32, Obj, *const Matrix, f32, *mut RectF) -> Hr =
        unsafe { m(g, 5) };
    (f(g, width, style, mat, 0.25, &mut r), r)
}

fn fill_contains(g: Obj, p: Point) -> (Hr, i32) {
    let mut v = -1;
    let f: extern "system" fn(Obj, Point, *const Matrix, f32, *mut i32) -> Hr = unsafe { m(g, 7) };
    (f(g, p, null(), 0.25, &mut v), v)
}

/// ID2D1Geometry::ComputeArea, untransformed.
fn area(g: Obj) -> (Hr, f32) {
    let mut v = -1.0;
    let f: extern "system" fn(Obj, *const Matrix, f32, *mut f32) -> Hr =
        unsafe { m(g, GEO_COMPUTE_AREA) };
    (f(g, null(), 0.25, &mut v), v)
}

/// ID2D1Geometry::ComputeLength, untransformed.
fn length(g: Obj) -> (Hr, f32) {
    let mut v = -1.0;
    let f: extern "system" fn(Obj, *const Matrix, f32, *mut f32) -> Hr =
        unsafe { m(g, GEO_COMPUTE_LENGTH) };
    (f(g, null(), 0.25, &mut v), v)
}

/// How many references `o` holds: AddRef, then what Release answers.
fn refs(o: Obj) -> u32 {
    let f: extern "system" fn(Obj) -> u32 = unsafe { m(o, 1) };
    f(o);
    release(o)
}

/// ID2D1Factory::CreateGeometryGroup over `src` in fill mode `mode`.
fn geometry_group(f: Obj, mode: u32, src: &[Obj]) -> (Hr, Obj) {
    obj3(f, F_CREATE_GEOMETRY_GROUP, mode, src.as_ptr(), src.len() as u32)
}

/// Meshes: what a tessellation sink takes, and how FillMesh draws it.
fn meshes(c: &mut Checks, f: Obj, wic: Obj) -> Result<(), u32> {
    section("meshes");
    let (r_, w_) = (0xffff_0000, 0xffff_ffff);
    let cv = Canvas::new(f, wic, 20, 20, ALIASED);
    let red = solid(cv.rt, RED);
    let (r, mesh) = obj0(cv.rt, RT_CREATE_MESH);
    c.hr(r, S_OK)?;
    c.ok(!mesh.is_null(), 0)?;
    // One object with both interfaces, and the target's factory.
    for iid in [IID_MESH, IID_RESOURCE] {
        let (r, same) = qi(mesh, &iid);
        c.hr(r, S_OK)?;
        c.eq(same as u64, mesh as u64)?;
        release(same);
    }
    let mf = out_obj(mesh, MESH_GET_FACTORY);
    c.eq(mf as u64, f as u64)?;
    release(mf);
    // One sink at a time.
    let (r, sink) = obj0(mesh, MESH_OPEN);
    c.hr(r, S_OK)?;
    c.ok(!sink.is_null(), 0)?;
    c.hr(qi(sink, &IID_TESSELLATION_SINK).0, S_OK)?;
    let (r, none) = obj0(mesh, MESH_OPEN);
    c.hr(r, D2DERR_WRONG_STATE)?;
    c.ok(none.is_null(), none as u64)?;
    // Two triangles wound opposite ways: a mesh fills both.
    let tris = [
        Triangle { a: pt(4.0, 4.0), b: pt(12.0, 4.0), c: pt(4.0, 12.0) },
        Triangle { a: pt(14.0, 14.0), b: pt(14.0, 18.0), c: pt(18.0, 14.0) },
    ];
    call2(sink, SINK_ADD_TRIANGLES, tris.as_ptr(), 2u32);
    c.hr(hr0(sink, SINK_CLOSE), S_OK)?;
    c.hr(hr0(sink, SINK_CLOSE), D2DERR_WRONG_STATE)?;
    // A closed mesh takes no more triangles and opens no second sink.
    let after = [Triangle { a: pt(0.0, 16.0), b: pt(4.0, 16.0), c: pt(0.0, 20.0) }];
    call2(sink, SINK_ADD_TRIANGLES, after.as_ptr(), 1u32);
    let (r, none) = obj0(mesh, MESH_OPEN);
    c.hr(r, D2DERR_WRONG_STATE)?;
    c.ok(none.is_null(), none as u64)?;
    release(sink);
    call2(cv.rt, RT_FILL_MESH, mesh, red);
    c.hr(cv.end(), S_OK)?;
    // A pixel is filled when its centre is inside the triangle; the
    // hypotenuse is a right edge, so a centre on it is outside.
    c.px(cv.at(4, 4), r_)?;
    c.px(cv.at(10, 4), r_)?;
    c.px(cv.at(11, 4), w_)?; // centre (11.5, 4.5): on the hypotenuse
    c.px(cv.at(4, 10), r_)?;
    c.px(cv.at(4, 11), w_)?;
    c.px(cv.at(5, 9), r_)?;
    c.px(cv.at(6, 9), w_)?;
    c.px(cv.at(3, 4), w_)?;
    c.px(cv.at(16, 14), r_)?;
    c.px(cv.at(17, 14), w_)?;
    c.px(cv.at(14, 16), r_)?;
    c.px(cv.at(14, 17), w_)?; // centre (14.5, 17.5): on the hypotenuse
    c.px(cv.at(0, 16), w_)?; // the triangle added after Close
    release(red);

    // The antialias mode is the one FillMesh sees, and a mesh is
    // aliased only. The mesh is the other target's, of this factory.
    let cv2 = Canvas::new(f, wic, 20, 20, PER_PRIMITIVE);
    let red2 = solid(cv2.rt, RED);
    call2(cv2.rt, RT_FILL_MESH, mesh, red2);
    call1(cv2.rt, RT_SET_AA, ALIASED);
    c.hr(cv2.end(), D2DERR_WRONG_STATE)?;
    release(red2);
    drop(cv2);
    let cv3 = Canvas::new(f, wic, 20, 20, ALIASED);
    let red3 = solid(cv3.rt, RED);
    call2(cv3.rt, RT_FILL_MESH, mesh, red3);
    call1(cv3.rt, RT_SET_AA, PER_PRIMITIVE);
    c.hr(cv3.end(), S_OK)?;
    c.px(cv3.at(4, 4), r_)?;
    release(red3);
    drop(cv3);

    // Through the transform.
    let cv4 = Canvas::new(f, wic, 20, 20, ALIASED);
    let red4 = solid(cv4.rt, RED);
    let t = translate(2.0, 3.0);
    call1(cv4.rt, RT_SET_TRANSFORM, &t as *const Matrix);
    call2(cv4.rt, RT_FILL_MESH, mesh, red4);
    call1(cv4.rt, RT_SET_TRANSFORM, &IDENTITY as *const Matrix);
    c.hr(cv4.end(), S_OK)?;
    c.px(cv4.at(6, 7), r_)?;
    c.px(cv4.at(12, 7), r_)?;
    c.px(cv4.at(13, 7), w_)?;
    c.px(cv4.at(6, 13), r_)?;
    c.px(cv4.at(6, 14), w_)?;
    release(red4);
    drop(cv4);

    // Through the clip.
    let cv5 = Canvas::new(f, wic, 20, 20, ALIASED);
    let red5 = solid(cv5.rt, RED);
    let clip = rc(6.0, 0.0, 20.0, 20.0);
    call2(cv5.rt, RT_PUSH_CLIP, &clip as *const RectF, ALIASED);
    call2(cv5.rt, RT_FILL_MESH, mesh, red5);
    call0(cv5.rt, RT_POP_CLIP);
    c.hr(cv5.end(), S_OK)?;
    c.px(cv5.at(5, 5), w_)?;
    c.px(cv5.at(6, 6), r_)?;
    release(red5);
    drop(cv5);

    // Through the brush's opacity.
    let cv6 = Canvas::new(f, wic, 20, 20, ALIASED);
    let red6 = solid(cv6.rt, RED);
    call1(red6, BRUSH_SET_OPACITY, 0.5f32);
    call2(cv6.rt, RT_FILL_MESH, mesh, red6);
    c.hr(cv6.end(), S_OK)?;
    let px = cv6.at(5, 5);
    info("mesh at half opacity", px.into());
    c.ok(
        channel(px, 16) == 255
            && (112..=144).contains(&channel(px, 8))
            && (112..=144).contains(&channel(px, 0)),
        px.into(),
    )?;
    release(red6);
    drop(cv6);

    // An empty mesh draws nothing; a mesh whose sink is still open
    // fails the frame.
    let cv7 = Canvas::new(f, wic, 20, 20, ALIASED);
    let red7 = solid(cv7.rt, RED);
    let (r, empty) = obj0(cv7.rt, RT_CREATE_MESH);
    c.hr(r, S_OK)?;
    let (r, esink) = obj0(empty, MESH_OPEN);
    c.hr(r, S_OK)?;
    c.hr(hr0(esink, SINK_CLOSE), S_OK)?;
    release(esink);
    call2(cv7.rt, RT_FILL_MESH, empty, red7);
    c.hr(cv7.end(), S_OK)?;
    c.px(cv7.at(5, 5), w_)?;
    release(empty);
    release(red7);
    drop(cv7);
    let cv8 = Canvas::new(f, wic, 20, 20, ALIASED);
    let red8 = solid(cv8.rt, RED);
    let (r, open) = obj0(cv8.rt, RT_CREATE_MESH);
    c.hr(r, S_OK)?;
    let (r, osink) = obj0(open, MESH_OPEN);
    c.hr(r, S_OK)?;
    call2(osink, SINK_ADD_TRIANGLES, tris.as_ptr(), 1u32);
    call2(cv8.rt, RT_FILL_MESH, open, red8);
    c.hr(cv8.end(), D2DERR_WRONG_STATE)?;
    release(osink);
    release(open);
    release(red8);
    drop(cv8);

    // A mesh of another factory is none of this one's.
    let mut f2 = null_mut();
    // SAFETY: valid arguments.
    unsafe { c.hr(D2D1CreateFactory(0, &IID_FACTORY, null(), &mut f2), S_OK)? };
    let cvf = Canvas::new(f2, wic, 20, 20, ALIASED);
    let (r, foreign) = obj0(cvf.rt, RT_CREATE_MESH);
    c.hr(r, S_OK)?;
    let (r, fsink) = obj0(foreign, MESH_OPEN);
    c.hr(r, S_OK)?;
    call2(fsink, SINK_ADD_TRIANGLES, tris.as_ptr(), 1u32);
    c.hr(hr0(fsink, SINK_CLOSE), S_OK)?;
    release(fsink);
    c.hr(cvf.end(), S_OK)?;
    drop(cvf);
    let cv9 = Canvas::new(f, wic, 20, 20, ALIASED);
    let red9 = solid(cv9.rt, RED);
    call2(cv9.rt, RT_FILL_MESH, foreign, red9);
    c.hr(cv9.end(), D2DERR_WRONG_FACTORY)?;
    c.px(cv9.at(5, 5), w_)?;
    release(red9);
    drop(cv9);
    release(foreign);
    release(f2);

    // A mesh that was never opened has no tessellation either: the
    // frame fails and it can still be opened afterwards.
    let cv10 = Canvas::new(f, wic, 20, 20, ALIASED);
    let red10 = solid(cv10.rt, RED);
    let (r, fresh) = obj0(cv10.rt, RT_CREATE_MESH);
    c.hr(r, S_OK)?;
    call2(cv10.rt, RT_FILL_MESH, fresh, red10);
    c.hr(cv10.end(), D2DERR_WRONG_STATE)?;
    c.px(cv10.at(5, 5), w_)?;
    let (r, late) = obj0(fresh, MESH_OPEN);
    c.hr(r, S_OK)?;
    c.ok(!late.is_null(), 0)?;
    release(late);
    release(fresh);
    release(red10);
    drop(cv10);

    // Every triangle blends on its own, as the hardware draws a
    // triangle list: where two of one mesh overlap, a half transparent
    // brush blends twice.
    let cv11 = Canvas::new(f, wic, 20, 20, ALIASED);
    let red11 = solid(cv11.rt, RED);
    let (r, over) = obj0(cv11.rt, RT_CREATE_MESH);
    c.hr(r, S_OK)?;
    let (r, osink2) = obj0(over, MESH_OPEN);
    c.hr(r, S_OK)?;
    let pair = [
        Triangle { a: pt(4.0, 4.0), b: pt(14.0, 4.0), c: pt(4.0, 14.0) },
        Triangle { a: pt(6.0, 2.0), b: pt(16.0, 2.0), c: pt(6.0, 12.0) },
    ];
    call2(osink2, SINK_ADD_TRIANGLES, pair.as_ptr(), 2u32);
    c.hr(hr0(osink2, SINK_CLOSE), S_OK)?;
    release(osink2);
    call1(red11, BRUSH_SET_OPACITY, 0.5f32);
    call2(cv11.rt, RT_FILL_MESH, over, red11);
    c.hr(cv11.end(), S_OK)?;
    let one = cv11.at(5, 5);
    let both = cv11.at(8, 6);
    info("one mesh triangle at half opacity", one.into());
    info("two mesh triangles over each other", both.into());
    c.ok(channel(one, 16) == 255 && (112..=144).contains(&channel(one, 8)), one.into())?;
    // Blended twice: about a quarter of the white left, and darker than
    // where only one triangle covers.
    c.ok(channel(both, 16) == 255 && (48..=80).contains(&channel(both, 8)), both.into())?;
    c.ok(channel(both, 8) + 32 < channel(one, 8), both.into())?;
    release(over);
    release(red11);
    drop(cv11);

    release(mesh);
    drop(cv);
    Ok(())
}

fn geometries(c: &mut Checks, f: Obj, wic: Obj) -> Result<(), u32> {
    section("geometries");
    // A path geometry's states (test_path_geometry).
    let (r, g) = obj0(f, F_CREATE_PATH_GEOMETRY);
    c.hr(r, S_OK)?;
    let mut n = 99u32;
    c.hr(hr1(g, 20, &mut n as *mut u32), D2DERR_WRONG_STATE)?;
    let (r, sink) = obj0(g, 17);
    c.hr(r, S_OK)?;
    let (r, _) = obj0(g, 17);
    c.hr(r, D2DERR_WRONG_STATE)?;
    c.hr(hr1(g, 19, &mut n as *mut u32), D2DERR_WRONG_STATE)?;
    call2(sink, 5, pt(0.0, 0.0), 0u32);
    call1(sink, 10, pt(16.0, 0.0)); // AddLine
    call1(sink, 10, pt(0.0, 16.0));
    call1(sink, 8, 1u32); // closed
    // A hollow figure is not filled.
    call2(sink, 5, pt(20.0, 20.0), 1u32);
    let bz = Bezier { p1: pt(30.0, 20.0), p2: pt(30.0, 30.0), p3: pt(20.0, 30.0) };
    call1(sink, 11, &bz as *const Bezier); // AddBezier
    call1(sink, 8, 0u32);
    c.hr(hr0(sink, 9), S_OK)?;
    c.hr(hr0(sink, 9), D2DERR_WRONG_STATE)?;
    release(sink);
    c.hr(hr1(g, 20, &mut n as *mut u32), S_OK)?;
    c.eq(n.into(), 2)?;
    c.hr(hr1(g, 19, &mut n as *mut u32), S_OK)?;
    c.eq(n.into(), 4)?; // two lines, the closing line, the Bézier
    c.ok(fill_contains(g, pt(2.0, 2.0)) == (S_OK, 1), 0)?;
    c.ok(fill_contains(g, pt(14.0, 14.0)) == (S_OK, 0), 0)?;
    c.ok(fill_contains(g, pt(24.0, 25.0)) == (S_OK, 0), 0)?;
    // GetBounds is the fill's: the hollow Bézier figure is not in it,
    // although the widened bounds below cover it (all measured).
    let (r, fill) = get_bounds(g, null());
    c.hr(r, S_OK)?;
    c.ok(fill == rc(0.0, 0.0, 16.0, 16.0), u64::from(fill.b.to_bits()))?;
    // A width of zero asks for every figure's points, hollow ones too.
    let (r, zero) = widened(g, 0.0, null_mut(), null());
    c.hr(r, S_OK)?;
    c.near(zero.l, 0.0, 0.01)?;
    c.near(zero.t, 0.0, 0.01)?;
    // The Bézier's farthest point: x = 20 + 0.75 * 10.
    c.near(zero.r, 27.5, 0.05)?;
    c.near(zero.b, 30.0, 0.01)?;
    // A width of its own: the outline that stroke would cover, with the
    // triangle's right-angled corner mitered out to (-1,-1) and the
    // Bézier's ends capped flat.
    let (r, wide) = widened(g, 2.0, null_mut(), null());
    c.hr(r, S_OK)?;
    c.near(wide.l, -1.0, 0.01)?;
    c.near(wide.t, -1.0, 0.01)?;
    c.near(wide.r, 28.5, 0.05)?;
    c.near(wide.b, 31.0, 0.05)?;
    // A negative width is its absolute value.
    let (_, same) = widened(g, -2.0, null_mut(), null());
    c.ok(same == wide, u64::from(same.r.to_bits()))?;
    release(g);

    // Nothing but hollow figures: a fill draws none of them, so there
    // are no fill bounds at all -- the rectangle Direct2D gives a
    // geometry with nothing to measure has +inf corners and +FLT_MAX
    // extents -- while the widened bounds are the stroke's outline, so
    // they honour its caps and joins: flat caps and a mitered corner
    // reach (20,19)-(31,30) and round ones (19,19)-(31,31).
    let (_, hollow) = obj0(f, F_CREATE_PATH_GEOMETRY);
    let (_, hsink) = obj0(hollow, 17);
    call2(hsink, 5, pt(20.0, 20.0), 1u32); // BeginFigure, hollow
    call1(hsink, 10, pt(30.0, 20.0));
    call1(hsink, 10, pt(30.0, 30.0));
    call1(hsink, 8, 0u32); // EndFigure, open
    c.hr(hr0(hsink, 9), S_OK)?;
    release(hsink);
    let (r, empty) = get_bounds(hollow, null());
    c.hr(r, S_OK)?;
    c.ok(
        empty.l.to_bits() == 0x7f80_0000
            && empty.t.to_bits() == 0x7f80_0000
            && empty.r.to_bits() == 0x7f7f_ffff
            && empty.b.to_bits() == 0x7f7f_ffff,
        u64::from(empty.r.to_bits()),
    )?;
    let (_, points) = widened(hollow, 0.0, null_mut(), null());
    c.ok(points == rc(20.0, 20.0, 30.0, 30.0), u64::from(points.r.to_bits()))?;
    let (_, flat) = widened(hollow, 2.0, null_mut(), null());
    c.near(flat.l, 20.0, 0.01)?;
    c.near(flat.t, 19.0, 0.01)?;
    c.near(flat.r, 31.0, 0.01)?;
    c.near(flat.b, 30.0, 0.01)?;
    let props = StrokeProps {
        start_cap: 2,
        end_cap: 2,
        dash_cap: 0,
        join: 2,
        miter_limit: 10.0,
        dash_style: 0,
        dash_offset: 0.0,
    };
    let (r, style) =
        obj3(f, F_CREATE_STROKE_STYLE, &props as *const StrokeProps, null::<f32>(), 0u32);
    c.hr(r, S_OK)?;
    let (_, round) = widened(hollow, 2.0, style, null());
    c.near(round.l, 19.0, 0.05)?;
    c.near(round.t, 19.0, 0.05)?;
    c.near(round.r, 31.0, 0.05)?;
    c.near(round.b, 31.0, 0.05)?;
    release(style);
    release(hollow);

    // A closed figure of two points doubles back on itself, so its join
    // has no miter of its own: Direct2D takes it to the limit (10 by
    // default) past each end, whatever the segment is long (measured).
    let back = path(f, &[(&[pt(20.0, 20.0), pt(30.0, 20.0)], true)], false);
    let (r, spike) = widened(back, 2.0, null_mut(), null());
    c.hr(r, S_OK)?;
    c.near(spike.l, 10.0, 0.01)?;
    c.near(spike.t, 19.0, 0.01)?;
    c.near(spike.r, 40.0, 0.01)?;
    c.near(spike.b, 21.0, 0.01)?;
    release(back);

    // The widening happens in the geometry's own coordinates and the
    // transform applies to the outline afterwards: a rectangle widened
    // by 2 and then scaled by 2 in x keeps 1 of outline on each side in
    // x, where widening the scaled rectangle would give 2 (measured).
    let (_, wide_rect) = obj1(f, F_CREATE_RECT_GEOMETRY, &rc(4.0, 4.0, 12.0, 12.0) as *const RectF);
    let twice = Matrix { m: [2.0, 0.0, 0.0, 1.0, 0.0, 0.0] };
    let (_, scaled) = widened(wide_rect, 2.0, null_mut(), &twice);
    c.near(scaled.l, 6.0, 0.01)?;
    c.near(scaled.t, 3.0, 0.01)?;
    c.near(scaled.r, 26.0, 0.01)?;
    c.near(scaled.b, 13.0, 0.01)?;
    let (_, scaled_fill) = get_bounds(wide_rect, &twice);
    c.ok(scaled_fill == rc(8.0, 4.0, 24.0, 12.0), u64::from(scaled_fill.r.to_bits()))?;
    release(wide_rect);

    // Nested squares, both clockwise: alternate leaves a hole, winding not.
    let outer = [pt(0.0, 0.0), pt(16.0, 0.0), pt(16.0, 16.0), pt(0.0, 16.0)];
    let inner = [pt(4.0, 4.0), pt(12.0, 4.0), pt(12.0, 12.0), pt(4.0, 12.0)];
    let alternate = path(f, &[(&outer, true), (&inner, true)], false);
    let winding = path(f, &[(&outer, true), (&inner, true)], true);
    c.ok(fill_contains(alternate, pt(8.0, 8.0)) == (S_OK, 0), 0)?;
    c.ok(fill_contains(alternate, pt(2.0, 8.0)) == (S_OK, 1), 0)?;
    c.ok(fill_contains(winding, pt(8.0, 8.0)) == (S_OK, 1), 0)?;
    let cv = Canvas::new(f, wic, 40, 16, ALIASED);
    let black = solid(cv.rt, BLACK);
    fill_geometry(cv.rt, alternate, black);
    let t = translate(20.0, 0.0);
    call1(cv.rt, RT_SET_TRANSFORM, &t as *const Matrix);
    fill_geometry(cv.rt, winding, black);
    c.hr(cv.end(), S_OK)?;
    c.px(cv.at(2, 8), 0xff00_0000)?;
    c.px(cv.at(8, 8), 0xffff_ffff)?;
    c.px(cv.at(28, 8), 0xff00_0000)?;
    c.px(cv.at(17, 8), 0xffff_ffff)?;
    release(alternate);
    release(winding);

    // ComputeArea is the area a fill would cover, so the fill mode
    // governs it and summing the figures' own areas is not it: two
    // concentric squares wound the same way leave a hole under
    // alternate but not under winding, and wound against each other
    // leave one under either; a figure that crosses itself counts each
    // lobe once. ComputeLength is the figures' perimeters whatever the
    // mode (all measured).
    let big = [pt(0.0, 0.0), pt(40.0, 0.0), pt(40.0, 40.0), pt(0.0, 40.0)];
    let small = [pt(10.0, 10.0), pt(30.0, 10.0), pt(30.0, 30.0), pt(10.0, 30.0)];
    let against = [pt(10.0, 10.0), pt(10.0, 30.0), pt(30.0, 30.0), pt(30.0, 10.0)];
    let bow = [pt(0.0, 0.0), pt(40.0, 40.0), pt(40.0, 0.0), pt(0.0, 40.0)];
    for (figs, mode, want) in [
        (&[(&big[..], true), (&small[..], true)][..], false, 1200.0),
        (&[(&big[..], true), (&small[..], true)][..], true, 1600.0),
        (&[(&big[..], true), (&against[..], true)][..], false, 1200.0),
        (&[(&big[..], true), (&against[..], true)][..], true, 1200.0),
        (&[(&bow[..], true)][..], false, 800.0),
        (&[(&bow[..], true)][..], true, 800.0),
    ] {
        let g = path(f, figs, mode);
        let (r, a) = area(g);
        c.hr(r, S_OK)?;
        c.near(a, want, 1.0)?;
        let (r, l) = length(g);
        c.hr(r, S_OK)?;
        c.near(l, if figs.len() == 1 { 193.137 } else { 240.0 }, 0.01)?;
        release(g);
    }

    // DrawGeometry and DrawEllipse strokes.
    let cv2 = Canvas::new(f, wic, 32, 32, ALIASED);
    let (_, rg) = obj1(f, F_CREATE_RECT_GEOMETRY, &rc(4.0, 4.0, 12.0, 12.0) as *const RectF);
    let mut got = RectF::default();
    call1(rg, 17, &mut got as *mut RectF); // GetRect
    c.ok(got == rc(4.0, 4.0, 12.0, 12.0), 0)?;
    let fg: extern "system" fn(Obj, Obj, Obj, f32, Obj) = unsafe { m(cv2.rt, RT_DRAW_GEOMETRY) };
    fg(cv2.rt, rg, black, 2.0, null_mut());
    let e = Ellipse { c: pt(22.0, 22.0), rx: 6.0, ry: 6.0 };
    let fe: extern "system" fn(Obj, *const Ellipse, Obj, f32, Obj) =
        unsafe { m(cv2.rt, RT_DRAW_ELLIPSE) };
    fe(cv2.rt, &e, black, 2.0, null_mut());
    c.hr(cv2.end(), S_OK)?;
    c.px(cv2.at(3, 8), 0xff00_0000)?;
    c.px(cv2.at(4, 8), 0xff00_0000)?;
    c.px(cv2.at(8, 8), 0xffff_ffff)?;
    c.px(cv2.at(2, 8), 0xffff_ffff)?;
    c.px(cv2.at(3, 3), 0xff00_0000)?; // the miter corner
    c.px(cv2.at(22, 16), 0xff00_0000)?; // the ellipse's top
    c.px(cv2.at(22, 22), 0xffff_ffff)?;
    c.px(cv2.at(22, 13), 0xffff_ffff)?;
    // An ellipse geometry's bounds.
    let ell = Ellipse { c: pt(10.0, 10.0), rx: 5.0, ry: 3.0 };
    let (r, eg) = obj1(f, F_CREATE_ELLIPSE_GEOMETRY, &ell as *const Ellipse);
    c.hr(r, S_OK)?;
    let (r, eb) = get_bounds(eg, null());
    c.hr(r, S_OK)?;
    c.ok(eb == rc(5.0, 7.0, 15.0, 13.0), u64::from(eb.l.to_bits()))?;
    release(eg);
    release(rg);
    release(black);
    Ok(())
}

/// Geometry groups: what a group of geometries answers, and how its own
/// fill mode governs the figures its sources bring.
/// ID2D1Geometry::CombineWithGeometry into a path geometry of its own,
/// which is what a program draws with afterwards: the combination's
/// result and the geometry holding it.
fn combined(f: Obj, a: Obj, b: Obj, mode: u32) -> (Hr, Obj) {
    let (_, g) = obj0(f, F_CREATE_PATH_GEOMETRY);
    let (_, sink) = obj0(g, 17); // Open
    let combine: extern "system" fn(Obj, Obj, u32, *const Matrix, f32, Obj) -> Hr =
        unsafe { m(a, GEO_COMBINE) };
    let r = combine(a, b, mode, null(), 0.25, sink);
    hr0(sink, 9); // Close
    release(sink);
    (r, g)
}

/// Is `g`'s area `want`, give or take what flattening a curve to a
/// tolerance costs? Windows' own answer for a rounded rectangle is
/// 5 square units under its exact area at tolerance 0.25, so a
/// combination's area is only ever this close.
fn area_near(c: &mut Checks, g: Obj, want: f32) -> Result<(), u32> {
    let (r, got) = area(g);
    c.hr(r, S_OK)?;
    c.ok((got - want).abs() < 8.0, u64::from(got.to_bits()))
}

/// What a fill of `g` covers at `p`.
fn covers(c: &mut Checks, g: Obj, p: Point, want: i32) -> Result<(), u32> {
    let (r, got) = fill_contains(g, p);
    c.hr(r, S_OK)?;
    c.eq(got as u64, want as u64)
}

/// Combining two geometries (Excel asks for a rectangle with a rounded
/// rectangle excluded from it, five times, and stops when it is
/// refused). Every expectation here was measured on Windows: the
/// areas and bounds are its answers to ComputeArea and GetBounds on
/// the path geometry the combination was streamed into, and the points
/// are what its FillContainsPoint says of the result.
fn combine(c: &mut Checks, f: Obj) -> Result<(), u32> {
    section("combine");
    let whole = rc(0.0, 0.0, 100.0, 50.0);
    let (_, rect) = obj1(f, F_CREATE_RECT_GEOMETRY, &whole as *const RectF);
    let inside = RoundedRect { r: rc(10.0, 10.0, 90.0, 40.0), rx: 8.0, ry: 8.0 };
    let crossing = RoundedRect { r: rc(60.0, 10.0, 140.0, 40.0), rx: 8.0, ry: 8.0 };
    let apart = RoundedRect { r: rc(200.0, 10.0, 280.0, 40.0), rx: 8.0, ry: 8.0 };
    let (_, g_in) = obj1(f, F_CREATE_ROUNDED_RECT_GEOMETRY, &inside as *const RoundedRect);
    let (_, g_cross) = obj1(f, F_CREATE_ROUNDED_RECT_GEOMETRY, &crossing as *const RoundedRect);
    let (_, g_away) = obj1(f, F_CREATE_ROUNDED_RECT_GEOMETRY, &apart as *const RoundedRect);
    let middle = Point { x: 50.0, y: 25.0 };
    let corner = Point { x: 2.0, y: 2.0 };
    let right = Point { x: 95.0, y: 45.0 };

    // Exclude, the rounded rectangle wholly inside: the rectangle with
    // a hole in it. Windows leaves the rectangle's own bounds, fills
    // 2660.02 of its 5000, and the middle of the hole is out of the
    // fill while the corners are in it (two figures, measured).
    let (r, g) = combined(f, rect, g_in, 3);
    c.hr(r, S_OK)?;
    let (r, b) = get_bounds(g, null());
    c.hr(r, S_OK)?;
    c.ok(b == whole, u64::from(b.r.to_bits()))?;
    area_near(c, g, 2660.02)?;
    covers(c, g, middle, 0)?;
    covers(c, g, corner, 1)?;
    covers(c, g, right, 1)?;
    release(g);

    // Exclude, the rounded rectangle crossing the right edge: what
    // sticks out is not in the answer (the bounds stay the
    // rectangle's), and what overlaps is cut out of it.
    let (r, g) = combined(f, rect, g_cross, 3);
    c.hr(r, S_OK)?;
    let (r, b) = get_bounds(g, null());
    c.hr(r, S_OK)?;
    c.ok(b == whole, u64::from(b.r.to_bits()))?;
    area_near(c, g, 3830.01)?;
    covers(c, g, middle, 1)?;
    covers(c, g, Point { x: 80.0, y: 25.0 }, 0)?;
    release(g);

    // Exclude, the two apart: the rectangle, whole.
    let (r, g) = combined(f, rect, g_away, 3);
    c.hr(r, S_OK)?;
    let (r, b) = get_bounds(g, null());
    c.hr(r, S_OK)?;
    c.ok(b == whole, u64::from(b.r.to_bits()))?;
    area_near(c, g, 5000.0)?;
    covers(c, g, middle, 1)?;
    release(g);

    // Union with a geometry inside it: the rectangle, whole.
    let (r, g) = combined(f, rect, g_in, 0);
    c.hr(r, S_OK)?;
    let (r, b) = get_bounds(g, null());
    c.hr(r, S_OK)?;
    c.ok(b == whole, u64::from(b.r.to_bits()))?;
    area_near(c, g, 5000.0)?;
    covers(c, g, middle, 1)?;
    release(g);

    // Intersect with the crossing one: only the overlap, and the
    // bounds shrink to it.
    let (r, g) = combined(f, rect, g_cross, 1);
    c.hr(r, S_OK)?;
    let (r, b) = get_bounds(g, null());
    c.hr(r, S_OK)?;
    c.ok(b == rc(60.0, 10.0, 100.0, 40.0), u64::from(b.l.to_bits()))?;
    area_near(c, g, 1169.99)?;
    covers(c, g, middle, 0)?;
    covers(c, g, Point { x: 80.0, y: 25.0 }, 1)?;
    release(g);

    // Xor with the crossing one: both, less the overlap, so the bounds
    // grow to hold the part that sticks out.
    let (r, g) = combined(f, rect, g_cross, 2);
    c.hr(r, S_OK)?;
    let (r, b) = get_bounds(g, null());
    c.hr(r, S_OK)?;
    c.ok(b == rc(0.0, 0.0, 140.0, 50.0), u64::from(b.r.to_bits()))?;
    area_near(c, g, 5000.0)?;
    covers(c, g, middle, 1)?;
    covers(c, g, Point { x: 80.0, y: 25.0 }, 0)?;
    covers(c, g, Point { x: 120.0, y: 25.0 }, 1)?;
    release(g);

    // A mode of its own: E_INVALIDARG, and nothing written. (A null
    // other geometry and a null sink both fault inside Windows' own
    // Direct2D, measured, so neither is asked of gala.)
    let (r, g) = combined(f, rect, g_in, 77);
    c.hr(r, E_INVALIDARG)?;
    release(g);

    release(g_away);
    release(g_cross);
    release(g_in);
    release(rect);
    Ok(())
}

fn geometry_groups(c: &mut Checks, f: Obj, wic: Obj) -> Result<(), u32> {
    section("geometry groups");
    // Two concentric squares, 40 x 40 around 20 x 20, each its own
    // rectangle geometry: the group is what makes one figure of each.
    let (_, outer) = obj1(f, F_CREATE_RECT_GEOMETRY, &rc(0.0, 0.0, 40.0, 40.0) as *const RectF);
    let (_, inner) = obj1(f, F_CREATE_RECT_GEOMETRY, &rc(10.0, 10.0, 30.0, 30.0) as *const RectF);
    let src = [outer, inner];
    c.eq(refs(outer).into(), 1)?;

    // A fill mode past WINDING is E_INVALIDARG and a source another
    // factory made is D2DERR_WRONG_FACTORY, neither leaving an object.
    let (r, none) = geometry_group(f, 7, &src);
    c.hr(r, E_INVALIDARG)?;
    c.eq(none as u64, 0)?;
    let mut f2 = null_mut();
    // SAFETY: valid arguments.
    unsafe { c.hr(D2D1CreateFactory(0, &IID_FACTORY, null(), &mut f2), S_OK)? };
    let (_, foreign) = obj1(f2, F_CREATE_RECT_GEOMETRY, &rc(0.0, 0.0, 4.0, 4.0) as *const RectF);
    let (r, none) = geometry_group(f, 0, &[outer, foreign]);
    c.hr(r, D2DERR_WRONG_FACTORY)?;
    c.eq(none as u64, 0)?;
    release(foreign);
    release(f2);

    // The group takes a reference to each source.
    let (r, alt) = geometry_group(f, 0, &src);
    c.hr(r, S_OK)?;
    c.eq(refs(outer).into(), 2)?;
    c.eq(refs(inner).into(), 2)?;
    c.eq(refs(alt).into(), 1)?;

    // One object answers IUnknown, ID2D1Resource, ID2D1Geometry and
    // ID2D1GeometryGroup at the same pointer, and no other geometry.
    for iid in [&IID_IUNKNOWN, &IID_RESOURCE, &IID_GEOMETRY, &IID_GEOMETRY_GROUP] {
        let (r, q) = qi(alt, iid);
        c.hr(r, S_OK)?;
        c.eq(q as u64, alt as u64)?;
        release(q);
    }
    let (r, q) = qi(alt, &IID_RECT_GEOMETRY);
    c.hr(r, E_NOINTERFACE)?;
    c.eq(q as u64, 0)?;
    let mut fac = null_mut();
    call1(alt, 3, &mut fac as *mut Obj); // GetFactory
    c.eq(fac as u64, f as u64)?;
    release(fac);

    // Its fill mode and its sources: GetSourceGeometries writes as many
    // as the group has, adds a reference to each, and zeroes the slots
    // past them; a count of zero writes none at all.
    c.eq(u32_0(alt, GG_GET_FILL_MODE).into(), 0)?;
    c.eq(u32_0(alt, GG_GET_SOURCE_COUNT).into(), 2)?;
    let mut back = [f; 4];
    call2(alt, GG_GET_SOURCES, back.as_mut_ptr(), 4u32);
    c.eq(back[0] as u64, outer as u64)?;
    c.eq(back[1] as u64, inner as u64)?;
    c.eq(back[2] as u64, 0)?;
    c.eq(back[3] as u64, 0)?;
    c.eq(refs(outer).into(), 3)?;
    release(outer);
    release(inner);
    let mut one = [f; 4];
    call2(alt, GG_GET_SOURCES, one.as_mut_ptr(), 1u32);
    c.eq(one[0] as u64, outer as u64)?;
    c.eq(one[1] as u64, f as u64)?;
    release(outer);
    let mut keep = [f; 4];
    call2(alt, GG_GET_SOURCES, keep.as_mut_ptr(), 0u32);
    c.eq(keep[0] as u64, f as u64)?;

    // The group measures the two squares as one geometry: the bounds are
    // their union and the length their sum, and the group's own fill
    // mode decides the middle -- alternate leaves it a hole, winding
    // fills it (all measured).
    let (r, b) = get_bounds(alt, null());
    c.hr(r, S_OK)?;
    c.ok(b == rc(0.0, 0.0, 40.0, 40.0), u64::from(b.r.to_bits()))?;
    c.ok(fill_contains(alt, pt(20.0, 20.0)) == (S_OK, 0), 0)?;
    c.ok(fill_contains(alt, pt(5.0, 5.0)) == (S_OK, 1), 0)?;
    let (r, a) = area(alt);
    c.hr(r, S_OK)?;
    c.near(a, 1200.0, 1.0)?;
    let (r, l) = length(alt);
    c.hr(r, S_OK)?;
    c.near(l, 240.0, 0.5)?;
    let (r, wind) = geometry_group(f, 1, &src);
    c.hr(r, S_OK)?;
    c.eq(u32_0(wind, GG_GET_FILL_MODE).into(), 1)?;
    let (r, wb) = get_bounds(wind, null());
    c.hr(r, S_OK)?;
    c.ok(wb == rc(0.0, 0.0, 40.0, 40.0), u64::from(wb.r.to_bits()))?;
    c.ok(fill_contains(wind, pt(20.0, 20.0)) == (S_OK, 1), 0)?;
    c.near(area(wind).1, 1600.0, 1.0)?;
    c.near(length(wind).1, 240.0, 0.5)?;

    // A group of groups is one source, and the outer group's fill mode
    // is the one that counts: the winding group inside an alternate one
    // has the hole back.
    let (r, nest) = geometry_group(f, 0, &[wind]);
    c.hr(r, S_OK)?;
    c.eq(u32_0(nest, GG_GET_SOURCE_COUNT).into(), 1)?;
    let (r, nb) = get_bounds(nest, null());
    c.hr(r, S_OK)?;
    c.ok(nb == rc(0.0, 0.0, 40.0, 40.0), u64::from(nb.r.to_bits()))?;
    c.ok(fill_contains(nest, pt(20.0, 20.0)) == (S_OK, 0), 0)?;
    c.near(area(nest).1, 1200.0, 1.0)?;
    c.near(length(nest).1, 240.0, 0.5)?;
    release(nest);

    // A group of nothing is a geometry with nothing to measure: the same
    // +inf corners and +FLT_MAX extents a path of hollow figures gives.
    let nothing: [Obj; 0] = [];
    let (r, empty) = geometry_group(f, 0, &nothing);
    c.hr(r, S_OK)?;
    c.eq(u32_0(empty, GG_GET_SOURCE_COUNT).into(), 0)?;
    let (r, eb) = get_bounds(empty, null());
    c.hr(r, S_OK)?;
    c.ok(
        eb.l.to_bits() == 0x7f80_0000
            && eb.t.to_bits() == 0x7f80_0000
            && eb.r.to_bits() == 0x7f7f_ffff
            && eb.b.to_bits() == 0x7f7f_ffff,
        u64::from(eb.r.to_bits()),
    )?;
    c.ok(fill_contains(empty, pt(20.0, 20.0)) == (S_OK, 0), 0)?;
    c.near(area(empty).1, 0.0, 0.01)?;
    c.near(length(empty).1, 0.0, 0.01)?;
    release(empty);

    // A path geometry whose sink is still open is a source all the same,
    // and the group measures the figures built so far -- where the path
    // geometry itself would answer D2DERR_WRONG_STATE (measured).
    let (_, part) = obj0(f, F_CREATE_PATH_GEOMETRY);
    let (_, psink) = obj0(part, 17);
    call2(psink, 5, pt(0.0, 0.0), 0u32); // BeginFigure, filled
    call1(psink, 10, pt(10.0, 10.0)); // AddLine
    let (r, half) = geometry_group(f, 0, &[part]);
    c.hr(r, S_OK)?;
    let (r, hb) = get_bounds(half, null());
    c.hr(r, S_OK)?;
    c.ok(hb == rc(0.0, 0.0, 10.0, 10.0), u64::from(hb.r.to_bits()))?;
    call1(psink, 8, 0u32); // EndFigure, open
    c.hr(hr0(psink, 9), S_OK)?; // Close (a figure left open would refuse it)
    release(psink);
    release(half);
    release(part);

    // FillGeometry draws a group: the hole under alternate, filled under
    // winding, each at the group's own coordinates.
    let cv = Canvas::new(f, wic, 80, 40, ALIASED);
    let black = solid(cv.rt, BLACK);
    fill_geometry(cv.rt, alt, black);
    let t = translate(40.0, 0.0);
    call1(cv.rt, RT_SET_TRANSFORM, &t as *const Matrix);
    fill_geometry(cv.rt, wind, black);
    c.hr(cv.end(), S_OK)?;
    c.px(cv.at(5, 5), 0xff00_0000)?;
    c.px(cv.at(20, 20), 0xffff_ffff)?;
    c.px(cv.at(45, 5), 0xff00_0000)?;
    c.px(cv.at(60, 20), 0xff00_0000)?;
    release(black);
    release(wind);

    // The group outlives the sources it holds: it still measures them
    // once every reference but its own is gone (measured).
    release(outer);
    release(inner);
    let (r, after) = get_bounds(alt, null());
    c.hr(r, S_OK)?;
    c.ok(after == rc(0.0, 0.0, 40.0, 40.0), u64::from(after.r.to_bits()))?;
    release(alt);
    Ok(())
}

/// A DIB section of `w` x `h` selected into a new memory DC.
fn dib_dc(w: i32, h: i32) -> Handle {
    let mut info = [0u8; 44];
    info[0] = 40;
    info[4..8].copy_from_slice(&w.to_le_bytes());
    info[8..12].copy_from_slice(&(-h).to_le_bytes());
    info[12] = 1;
    info[14] = 32;
    // SAFETY: plain GDI calls with our header.
    unsafe {
        let dc = CreateCompatibleDC(0);
        let mut bits = null_mut();
        let bm = CreateDIBSection(dc, info.as_ptr(), 0, &mut bits, 0, 0);
        DeleteObject(SelectObject(dc, bm));
        dc
    }
}

fn dc_target(c: &mut Checks, f: Obj) -> Result<(), u32> {
    section("DC target");
    for (format, alpha) in
        [(0, ALPHA_PREMULTIPLIED), (B8G8R8A8, ALPHA_UNKNOWN), (R8G8B8A8, ALPHA_PREMULTIPLIED)]
    {
        let mut p = props(format, alpha);
        p.dpi_x = 96.0;
        p.dpi_y = 96.0;
        let (r, _) = obj1(f, F_CREATE_DC_TARGET, &p as *const TargetProps);
        c.hr(r, D2DERR_UNSUPPORTED_PIXEL_FORMAT)?;
    }
    let mut p = props(B8G8R8A8, ALPHA_PREMULTIPLIED);
    p.dpi_x = 96.0;
    p.dpi_y = 96.0;
    let (r, rt) = obj1(f, F_CREATE_DC_TARGET, &p as *const TargetProps);
    c.hr(r, S_OK)?;
    let s: SizeU = ret(rt, RT_GET_PIXEL_SIZE);
    c.eq(u64::from(s.w) << 32 | u64::from(s.h), 0)?;
    call0(rt, RT_BEGIN);
    c.hr(end_draw(rt), D2DERR_WRONG_STATE)?;
    let rect = [0i32, 0, 16, 16];
    let bind = |rt: Obj, dc: Handle, r: *const [i32; 4]| -> Hr {
        let f: extern "system" fn(Obj, Handle, *const [i32; 4]) -> Hr = unsafe { m(rt, DC_BIND) };
        f(rt, dc, r)
    };
    c.hr(bind(rt, 0, &rect), E_INVALIDARG)?;
    let dc = dib_dc(16, 16);
    c.hr(bind(rt, dc, &rect), S_OK)?;
    let s: SizeF = ret(rt, RT_GET_SIZE);
    c.ok(s.w == 16.0 && s.h == 16.0, u64::from(s.w.to_bits()))?;
    call0(rt, RT_BEGIN);
    clear(rt, RED);
    c.hr(end_draw(rt), S_OK)?;
    // SAFETY (GetPixel, FillRect below): our DC.
    unsafe { c.eq(GetPixel(dc, 0, 0).into(), 0x0000ff)? };
    // An invalid DC keeps the binding.
    c.hr(bind(rt, 0xdead_beef, &rect), E_INVALIDARG)?;
    call0(rt, RT_BEGIN);
    clear(rt, BLUE);
    c.hr(end_draw(rt), S_OK)?;
    unsafe { c.eq(GetPixel(dc, 0, 0).into(), 0xff0000)? };
    // GDI's grey survives an empty frame, and the half not drawn on.
    unsafe { FillRect(dc, &rect, GetStockObject(2)) }; // GRAY_BRUSH
    unsafe { c.eq(GetPixel(dc, 0, 0).into(), 0x808080)? };
    call0(rt, RT_BEGIN);
    c.hr(end_draw(rt), S_OK)?;
    unsafe { c.eq(GetPixel(dc, 0, 0).into(), 0x808080)? };
    let green = solid(rt, GREEN);
    call0(rt, RT_BEGIN);
    fill_rect(rt, rc(0.0, 0.0, 8.0, 16.0), green);
    c.hr(end_draw(rt), S_OK)?;
    unsafe {
        c.eq(GetPixel(dc, 0, 0).into(), 0x00ff00)?;
        c.eq(GetPixel(dc, 12, 0).into(), 0x808080)?;
    }
    release(green);
    release(rt);
    // SAFETY: our DC.
    unsafe { DeleteDC(dc) };
    Ok(())
}

extern "system" fn wndproc(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> isize {
    // SAFETY: the window's own messages.
    unsafe {
        match msg {
            WM_PAINT if DEMO.load(Ordering::Relaxed) != 0 => {
                let mut ps = [0u8; 72];
                BeginPaint(hwnd, &mut ps);
                draw_demo(DEMO.load(Ordering::Relaxed) as Obj);
                EndPaint(hwnd, &ps);
                if !DRAWN.swap(true, Ordering::Relaxed) {
                    say("window drawn");
                }
                0
            }
            WM_CHAR if wparam == usize::from(b'q') => {
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000f;
const WM_CHAR: u32 = 0x0102;
const WS_OVERLAPPEDWINDOW: u32 = 0x00cf_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_POPUP: u32 = 0x8000_0000;

/// The demo window's target, and whether it was drawn once.
static DEMO: AtomicUsize = AtomicUsize::new(0);
static DRAWN: AtomicBool = AtomicBool::new(false);

fn wide<const N: usize>(s: &str) -> [u16; N] {
    let mut w = [0u16; N];
    for (i, b) in s.bytes().enumerate() {
        w[i] = u16::from(b);
    }
    w
}

fn window(style: u32, x: i32, y: i32, w: i32, h: i32, title: &str) -> Handle {
    let class = wide::<16>("GalaD2D");
    let title = wide::<32>(title);
    let wc = WndClassExW {
        size: core::mem::size_of::<WndClassExW>() as u32,
        style: 0,
        proc_: wndproc,
        class_extra: 0,
        window_extra: 0,
        instance: 0,
        icon: 0,
        cursor: 0,
        background: 0,
        menu_name: null(),
        class_name: class.as_ptr(),
        icon_small: 0,
    };
    // SAFETY: valid class and strings (a second registration fails
    // harmlessly).
    unsafe {
        RegisterClassExW(&wc);
        CreateWindowExW(0, class.as_ptr(), title.as_ptr(), style, x, y, w, h, 0, 0, 0, null_mut())
    }
}

fn hwnd_target(c: &mut Checks, f: Obj) -> Result<(), u32> {
    section("window target");
    let hwnd = window(WS_POPUP, 0, 0, 64, 64, "d2d1_test");
    c.ok(hwnd != 0, 0)?;
    let p = props(B8G8R8A8, ALPHA_PREMULTIPLIED);
    let mut hp = HwndProps { hwnd: 0, w: 64, h: 64, present: 0 };
    let (r, _) = obj2(f, F_CREATE_HWND_TARGET, &p as *const TargetProps, &hp as *const HwndProps);
    c.ok(r != S_OK, r as u32 as u64)?;
    hp.hwnd = hwnd;
    let formats: [(u32, u32, Hr, u32); 5] = [
        (0, ALPHA_UNKNOWN, S_OK, ALPHA_IGNORE),
        (0, ALPHA_PREMULTIPLIED, S_OK, ALPHA_PREMULTIPLIED),
        (0, ALPHA_STRAIGHT, D2DERR_UNSUPPORTED_PIXEL_FORMAT, 0),
        (B8G8R8A8, ALPHA_UNKNOWN, S_OK, ALPHA_IGNORE),
        (B8G8R8A8, ALPHA_STRAIGHT, D2DERR_UNSUPPORTED_PIXEL_FORMAT, 0),
    ];
    for (format, alpha, want, want_alpha) in formats {
        let p = props(format, alpha);
        let (r, rt) =
            obj2(f, F_CREATE_HWND_TARGET, &p as *const TargetProps, &hp as *const HwndProps);
        c.hr(r, want)?;
        if r == S_OK {
            let pf: PixelFormat = ret(rt, RT_GET_PIXEL_FORMAT);
            c.eq(
                u64::from(pf.format) << 32 | u64::from(pf.alpha),
                u64::from(B8G8R8A8) << 32 | u64::from(want_alpha),
            )?;
            release(rt);
        }
    }
    // Hardware asked for: Windows' adapter, gala's software rasterizer.
    let mut p = props(0, 0);
    p.kind = TYPE_HARDWARE;
    let (r, rt) = obj2(f, F_CREATE_HWND_TARGET, &p as *const TargetProps, &hp as *const HwndProps);
    c.hr(r, S_OK)?;
    let get_hwnd: extern "system" fn(Obj) -> Handle = unsafe { m(rt, HWND_GET_HWND) };
    c.eq(get_hwnd(rt) as u64, hwnd as u64)?;
    let size = SizeU { w: 128, h: 64 };
    c.hr(hr1(rt, HWND_RESIZE, &size as *const SizeU), S_OK)?;
    let s: SizeU = ret(rt, RT_GET_PIXEL_SIZE);
    c.eq(u64::from(s.w) << 32 | u64::from(s.h), 128 << 32 | 64)?;
    call0(rt, RT_BEGIN);
    clear(rt, GREEN);
    let red = solid(rt, RED);
    fill_rect(rt, rc(8.0, 8.0, 24.0, 24.0), red);
    c.hr(end_draw(rt), S_OK)?;
    release(red);
    release(rt);
    // SAFETY: our window.
    unsafe { DestroyWindow(hwnd) };
    Ok(())
}

/// The demo window's frame: a gradient, shapes, strokes and a path.
fn draw_demo(rt: Obj) {
    call0(rt, RT_BEGIN);
    clear(rt, WHITE);
    let s: SizeF = ret(rt, RT_GET_SIZE);
    let stops = [
        Stop { pos: 0.0, c: color(0.10, 0.30, 0.70, 1.0) },
        Stop { pos: 1.0, c: color(0.55, 0.80, 1.0, 1.0) },
    ];
    let mut coll = null_mut();
    let fs: extern "system" fn(Obj, *const Stop, u32, u32, u32, *mut Obj) -> Hr =
        unsafe { m(rt, RT_CREATE_STOPS) };
    fs(rt, stops.as_ptr(), 2, 0, 0, &mut coll);
    let line = [pt(0.0, 0.0), pt(0.0, s.h)];
    let (_, sky) = obj3(rt, RT_CREATE_LINEAR, &line as *const [Point; 2], null::<u8>(), coll);
    fill_rect(rt, rc(0.0, 0.0, s.w, s.h), sky);
    // A red rounded rectangle, a green circle, a yellow star.
    let red = solid(rt, color(0.86, 0.08, 0.24, 1.0));
    let rr = RoundedRect { r: rc(20.0, 20.0, 140.0, 100.0), rx: 16.0, ry: 16.0 };
    call2(rt, RT_FILL_ROUNDED, &rr as *const RoundedRect, red);
    let green = solid(rt, color(0.13, 0.55, 0.13, 1.0));
    let e = Ellipse { c: pt(220.0, 70.0), rx: 50.0, ry: 50.0 };
    call2(rt, RT_FILL_ELLIPSE, &e as *const Ellipse, green);
    let black = solid(rt, BLACK);
    let fe: extern "system" fn(Obj, *const Ellipse, Obj, f32, Obj) =
        unsafe { m(rt, RT_DRAW_ELLIPSE) };
    fe(rt, &e, black, 4.0, null_mut());
    // Lines of growing width.
    for i in 0..5 {
        let y = 130.0 + i as f32 * 14.0;
        draw_line(rt, pt(20.0, y), pt(140.0, y + 8.0), black, 1.0 + i as f32 * 2.0);
    }
    // A five-pointed star, filled by the winding rule.
    let mut fac = null_mut();
    call1(rt, 3, &mut fac as *mut Obj);
    let mut star = [pt(0.0, 0.0); 5];
    for (i, p) in star.iter_mut().enumerate() {
        let a = (i as f32 * 144.0 - 90.0) * core::f32::consts::PI / 180.0;
        // A polynomial sine/cosine is enough for a picture.
        let (sn, cs) = sincos(a);
        *p = pt(220.0 + 60.0 * cs, 200.0 + 60.0 * sn);
    }
    let g = path(fac, &[(&star, true)], true);
    let gold = solid(rt, color(1.0, 0.84, 0.0, 1.0));
    fill_geometry(rt, g, gold);
    let fg: extern "system" fn(Obj, Obj, Obj, f32, Obj) = unsafe { m(rt, RT_DRAW_GEOMETRY) };
    fg(rt, g, black, 2.0, null_mut());
    end_draw(rt);
    for o in [g, gold, black, green, red, sky, coll, fac] {
        release(o);
    }
}

/// sin and cos by Taylor series (|a| up to 2 pi, enough for the demo).
fn sincos(a: f32) -> (f32, f32) {
    let pi = core::f32::consts::PI;
    // a mod 2 pi, truncated as fmodf would (no `%` on floats: that is a
    // call to fmodf, which ARM64's compiler runtime does not have).
    let mut x = a - (a / (2.0 * pi)) as i32 as f32 * (2.0 * pi);
    if x > pi {
        x -= 2.0 * pi;
    }
    if x < -pi {
        x += 2.0 * pi;
    }
    let (mut s, mut c) = (0.0f32, 0.0f32);
    let (mut ts, mut tc) = (x, 1.0f32);
    for k in 0..10 {
        s += ts;
        c += tc;
        let n = 2.0 * k as f32;
        ts *= -x * x / ((n + 2.0) * (n + 3.0));
        tc *= -x * x / ((n + 1.0) * (n + 2.0));
    }
    (s, c)
}

/// `d2d1_test window`: the demo window until the key q.
fn demo(f: Obj) -> Result<(), u32> {
    let hwnd = window(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 400, 300, "Direct2D");
    if hwnd == 0 {
        return Err(1);
    }
    let p = props(0, 0);
    let hp = HwndProps { hwnd, w: 0, h: 0, present: 0 };
    let (r, rt) = obj2(f, F_CREATE_HWND_TARGET, &p as *const TargetProps, &hp as *const HwndProps);
    if r != S_OK {
        return Err(2);
    }
    DEMO.store(rt as usize, Ordering::Relaxed);
    // SAFETY: the window's message loop, with our message buffer.
    unsafe {
        let mut msg: Msg = core::mem::zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    DEMO.store(0, Ordering::Relaxed);
    release(rt);
    Ok(())
}

fn has_arg(arg: &str) -> bool {
    // SAFETY: the process's command line, NUL-terminated.
    let line = unsafe { GetCommandLineW() };
    let mut n = 0;
    // SAFETY: as above.
    while unsafe { *line.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: as above.
    let units = unsafe { core::slice::from_raw_parts(line, n) };
    let a: [u16; 16] = wide(arg);
    units.windows(arg.len()).any(|w| w == &a[..arg.len()])
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let mut wic = null_mut();
    // SAFETY: valid arguments (WINCODEC_SDK_VERSION2).
    unsafe { c.hr(WICCreateImagingFactory_Proxy(0x0237, &mut wic), S_OK)? };
    exports(&mut c)?;
    let f = factory(&mut c)?;
    if has_arg(" window") {
        return demo(f);
    }
    matrices(&mut c)?;
    state_blocks(&mut c, f, wic)?;
    wic_target(&mut c, f, wic)?;
    drawing(&mut c, f, wic)?;
    text(&mut c, f, wic)?;
    paints(&mut c, f, wic)?;
    brushes(&mut c, f, wic)?;
    meshes(&mut c, f, wic)?;
    geometries(&mut c, f, wic)?;
    combine(&mut c, f)?;
    geometry_groups(&mut c, f, wic)?;
    dc_target(&mut c, f)?;
    hwnd_target(&mut c, f)?;
    release(f);
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            Line::new().s(NAME.as_bytes()).s(b": ok\r\n").print();
            0
        }
        Err(n) => n,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
