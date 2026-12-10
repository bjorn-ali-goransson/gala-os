//! gala's DWrite.dll (DirectWrite, dwrite.h): the system font collection
//! and the font objects programs reach from it, as Microsoft documents
//! them, over gala's fonts. Chromium's browser process makes a factory at
//! start-up and hands it to Skia's font manager (`CHECK(!!factory)`), and
//! its font lookup table enumerates the collection.
//!
//! The collection has one family, Selawik (an open font with Segoe UI's
//! metrics, the one gdi32 draws with), in four faces: SemiLight (350),
//! Regular (400), SemiBold (600) and Bold (700), read from
//! `C:\Windows\Fonts\selawk*.ttf`. As gdi32 does, the faces programs ask
//! for by name that Windows ships (Segoe UI, Arial, Times New Roman, ...)
//! are found as Selawik (`FindFamilyName`).
//!
//! Every object reachable from the system collection is static (one per
//! font, file, face and string set): their AddRef and Release count
//! nothing, as nothing is ever freed. Font data comes from the files,
//! read whole into the process heap on first use; TrueType tables are
//! read with `ttf-parser`.
//!
//! A font file referenced by path (CreateFontFileReference, which Word
//! makes 484 of in one startup, one per font of its own install) is any
//! file the machine has: the path is opened, and what is in it decides
//! what it is -- Analyze says whether it holds a TrueType font or a
//! collection, and CreateFontFace gives the face, read with
//! `ttf-parser` like gala's own. The file name decides nothing. Such a
//! file keeps a slot of its own (its objects on the heap, one block per
//! path); a file with no font in it is a reference all the same, and
//! says so when a face is asked of it, as Windows does.
//!
//! Custom font files and collections (Chromium's renderer proxies its
//! fonts through them: its loaders serve the browser's handles to the
//! system's font files) are read through the caller's loaders and found
//! by content among the system's fonts: CreateCustomFontFileReference
//! gives that font's file, CreateCustomFontCollection the system
//! collection. Other fonts are not supported (ledger).
//!
//! Text-rendering parameters (`params`): the factory's own set, a
//! monitor's and a custom one, in one object answering
//! IDWriteRenderingParams and the three interfaces that extend it. They
//! are what Direct2D's drawing state blocks carry, and Word reads them
//! before its first frame.
//!
//! Text analysis (`analyze`): the one text analyzer, which itemizes a
//! string into script, bidi and line-break runs through the caller's
//! analysis source and sink, maps characters to a face's glyphs and
//! scales each glyph's design advance by the em size. Word's start-up
//! stops at the first refused `CreateTextAnalyzer` with "something went
//! wrong" (error 47) and nothing else, so an analyzer refused is a
//! program that cannot start: what is not measured yet is answered as
//! well as it can be and says so to the ledger, rather than refused.
//!
//! Glyphs as pixels and as outlines (`glyphs`), which is what Skia's
//! DirectWrite scaler draws text from: CreateGlyphRunAnalysis rasterizes
//! a glyph run (fontdue, as gdi32 draws Selawik) into an aliased or
//! ClearType coverage texture, and GetGlyphRunOutline gives a glyph's
//! TrueType outline to a geometry sink. Rotation, skew and sideways runs
//! are not supported (ledger, E_NOTIMPL).
//!
//! Text formats (`format`): what a piece of text is laid out with --
//! the family, weight, style, stretch, em size and locale, and the
//! paragraph's alignment, wrapping, direction, tab stop, line spacing
//! and trimming -- with typography (a font's features) and number
//! substitution beside them. Word's start-up makes 279 formats in the
//! tenth of a second before its window, and reads back what it set.
//!
//! GDI logical fonts (`logfont`): what one of gala's fonts or faces is
//! as a LOGFONT, which is how a program carries a font through the GDI
//! half of its own drawing.
//!
//! Text layouts (`layout`): a string, a format and a box, measured --
//! the lines it broke into, the clusters they are made of, the box the
//! text fills and the places a point or a position names, with every
//! value a format holds for the whole text held over ranges of it
//! instead. A GDI-compatible layout, which is the only kind Word asks
//! for, measures on GDI's pixel grid and reports in DIPs; the plain one
//! is the design metrics scaled. The ellipsis trimming sign a trimmed
//! line would end with is built and measured there too.
//!
//! Not there yet (each reported to the ledger, E_NOTIMPL): drawing --
//! nothing here rasterizes, so `Draw` is refused on a layout as on an
//! inline object -- the rest of the GDI interop object's methods (the
//! object itself answers for itself), and the IDWriteFactory1+
//! interfaces (QueryInterface says E_NOINTERFACE, which Skia accepts).

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

mod analyze;
mod font;
mod format;
mod glyphs;
mod layout;
mod logfont;
mod params;

extern crate alloc;
use gala_heap as _;

use core::ffi::c_void;

/// MSVC-target codegen references this marker symbol directly, so it cannot
/// come from an import.
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    // fontdue's hashing references it.
    fn strlen(s: *const u8) -> usize;
    // MSVC-target unwind tables reference it (gala's ntdll provides it).
    fn __CxxFrameHandler3();
    // The stack probe for frames over a page (ntdll exports it).
    fn __chkstk();
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
}

pub type HResult = i32;
pub const S_OK: HResult = 0;
pub const E_NOTIMPL: HResult = 0x8000_4001_u32 as i32;
pub const E_NOINTERFACE: HResult = 0x8000_4002_u32 as i32;
pub const E_POINTER: HResult = 0x8000_4003_u32 as i32;
pub const E_INVALIDARG: HResult = 0x8007_0057_u32 as i32;
pub const E_OUTOFMEMORY: HResult = 0x8007_000e_u32 as i32;
pub const E_FAIL: HResult = 0x8000_4005_u32 as i32;
/// The answers about a font file, measured on Windows (`dwrite_test`
/// step 12): a file that is not there, one that cannot be opened (a
/// directory), one with no font in it, a face the file cannot give, and
/// HRESULT_FROM_WIN32(ERROR_FILE_INVALID) for a file with nothing in it.
pub const DWRITE_E_FILENOTFOUND: HResult = 0x8898_5003_u32 as i32;
pub const DWRITE_E_FILEACCESS: HResult = 0x8898_5004_u32 as i32;
pub const DWRITE_E_FILEFORMAT: HResult = 0x8898_5000_u32 as i32;
pub const DWRITE_E_UNSUPPORTEDOPERATION: HResult = 0x8898_5009_u32 as i32;
pub const E_FILE_INVALID: HResult = 0x8007_03ee_u32 as i32;

/// Reports a gap (`what` with a detail) to the ledger.
pub fn missing(what: &[u8], detail: u64) {
    // SAFETY: a valid buffer; the service only reads it.
    unsafe { GalaRecordMissing(what.as_ptr(), what.len(), 2, detail) };
}

/// Records `dwrite.dll!<what>`: a call a program made and was answered,
/// the HRESULT as the detail (0 for success; ledger kind 14,
/// "answered"). A call that works leaves nothing else behind, so a
/// program that stops right after one shows how far it got -- and the
/// kind is not a gap's, so a run's thousands of answered layouts are
/// not ranked as things gala lacks (OBSERVABILITY "Missing-features
/// ledger").
pub fn answered(what: &[u8], hr: HResult) {
    let mut name = [0u8; 96];
    let mut n = 0;
    for &b in b"dwrite.dll!".iter().chain(what) {
        if n == name.len() {
            break;
        }
        name[n] = b;
        n += 1;
    }
    // SAFETY: a valid buffer; the service only reads it.
    unsafe { GalaRecordMissing(name.as_ptr(), n, 14, hr as u32 as u64) };
}

/// A COM interface identifier, as the bytes of a GUID in memory.
pub type Iid = [u8; 16];

/// The bytes of a GUID given as DEFINE_GUID does.
pub const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Iid {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

pub const IID_IUNKNOWN: Iid = guid(0, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
pub const IID_IDWRITE_FACTORY: Iid =
    guid(0xb859ee5a, 0xd838, 0x4b5b, [0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48]);

/// The factory interfaces this DLL answers. DirectWrite answers
/// IDWriteFactory and every revision after it (IDWriteFactory1 through
/// 7, each only adding methods to the one before) with the one factory
/// object, from QueryInterface and from DWriteCreateFactory alike --
/// measured on Windows. gala answers a revision when the methods that
/// revision adds exist, and refuses it until then, because a revision
/// answered but not implemented is worse for a program than one
/// refused: a program asks for the revision it would like, and takes a
/// fallback when it is refused, while a method that answers E_NOTIMPL is
/// an answer it did not plan for. Measured too -- Chromium asks for
/// IDWriteFactory2, and with it answered its first call
/// (GetSystemFontFallback) ends the browser on a CHECK, where the
/// refusal costs it only its font fallback. The refusal names the whole
/// IID, so a run says which revision was wanted (dwrite_test step 11).
const FACTORY_IIDS: [Iid; 1] = [IID_IDWRITE_FACTORY];

/// The GDI interop interfaces, which the one interop object answers.
const GDI_INTEROP_IIDS: [Iid; 2] = [
    guid(0x1edd9491, 0x9853, 0x4299, [0x89, 0x8f, 0x64, 0x32, 0x98, 0x3b, 0x6f, 0x3a]),
    guid(0x4556be70, 0x3abd, 0x4f70, [0x90, 0xbe, 0x42, 0x17, 0x80, 0xa6, 0xf5, 0x15]),
];

/// A vtable: the methods' addresses, in the interface's order.
pub struct VTable<const N: usize>(pub [*const (); N]);
// SAFETY: function addresses only, never written.
unsafe impl<const N: usize> Sync for VTable<N> {}

/// A vtable's address, as objects hold it.
pub const fn vt<const N: usize>(v: &'static VTable<N>) -> *const () {
    (v as *const VTable<N>).cast()
}

/// The factory (one for the process: shared and isolated factories behave
/// the same, as gala's collection never changes).
#[repr(C)]
struct Factory {
    vtbl: *const (),
}
// SAFETY: an immutable pointer to a static vtable.
unsafe impl Sync for Factory {}

static FACTORY: Factory = Factory { vtbl: vt(&FACTORY_VTBL) };

static FACTORY_VTBL: VTable<57> = VTable([
    factory_qi as *const (),
    static_add_ref as *const (),
    static_release as *const (),
    factory_get_system_font_collection as *const (),
    factory_create_custom_font_collection as *const (),
    factory_register_loader as *const (),
    factory_register_loader as *const (),
    factory_create_font_file_reference as *const (),
    factory_create_custom_font_file_reference as *const (),
    factory_create_font_face as *const (),
    params::factory_CreateRenderingParams as *const (),
    params::factory_CreateMonitorRenderingParams as *const (),
    params::factory_CreateCustomRenderingParams as *const (),
    factory_register_loader as *const (),
    factory_register_loader as *const (),
    format::factory_CreateTextFormat as *const (),
    format::factory_CreateTypography as *const (),
    factory_GetGdiInterop as *const (),
    layout::factory_CreateTextLayout as *const (),
    layout::factory_CreateGdiCompatibleTextLayout as *const (),
    layout::factory_CreateEllipsisTrimmingSign as *const (),
    analyze::factory_CreateTextAnalyzer as *const (),
    format::factory_CreateNumberSubstitution as *const (),
    glyphs::create_glyph_run_analysis as *const (),
    // IDWriteFactory1 and the revisions after it, in the order the
    // headers declare them, up to IDWriteFactory7's whole length: a
    // program that takes the factory for a later revision on the
    // Windows version alone, rather than asking for it, calls these
    // through this same vtable, and a slot that exists records the
    // method's name where a word past the end of the table would be
    // called as a function. They are also where a revision's methods
    // land when one is implemented and FACTORY_IIDS answers it.
    factory1_GetEudcFontCollection as *const (),
    factory1_CreateCustomRenderingParams as *const (),
    factory2_GetSystemFontFallback as *const (),
    factory2_CreateFontFallbackBuilder as *const (),
    factory2_TranslateColorGlyphRun as *const (),
    factory2_CreateCustomRenderingParams as *const (),
    factory2_CreateGlyphRunAnalysis as *const (),
    factory3_CreateGlyphRunAnalysis as *const (),
    factory3_CreateCustomRenderingParams as *const (),
    factory3_CreateFontFaceReference_file as *const (),
    factory3_CreateFontFaceReference_path as *const (),
    factory3_GetSystemFontSet as *const (),
    factory3_CreateFontSetBuilder as *const (),
    factory3_CreateFontCollectionFromFontSet as *const (),
    factory3_GetSystemFontCollection as *const (),
    factory3_GetFontDownloadQueue as *const (),
    factory4_TranslateColorGlyphRun as *const (),
    factory4_ComputeGlyphOrigins_baseline as *const (),
    factory4_ComputeGlyphOrigins_measuring as *const (),
    factory5_CreateFontSetBuilder as *const (),
    factory5_CreateInMemoryFontFileLoader as *const (),
    factory5_CreateHttpFontFileLoader as *const (),
    factory5_AnalyzeContainerType as *const (),
    factory5_UnpackFontFile as *const (),
    factory6_CreateFontFaceReference as *const (),
    factory6_CreateFontResource as *const (),
    factory6_GetSystemFontSet as *const (),
    factory6_GetSystemFontCollection as *const (),
    factory6_CreateFontCollectionFromFontSet as *const (),
    factory6_CreateFontSetBuilder as *const (),
    factory6_CreateTextFormat as *const (),
    factory7_GetSystemFontSet as *const (),
    factory7_GetSystemFontCollection as *const (),
]);

/// The GDI interop object (one for the factory, as Windows has it): the
/// bridge between a font and a LOGFONT, which Word asks the factory for
/// while it lays out its window's text. Its methods are not implemented;
/// each records its own name, so a run names the one a program wanted
/// rather than stopping with nothing said.
#[repr(C)]
struct GdiInterop {
    vtbl: *const (),
}
// SAFETY: an immutable pointer to a static vtable.
unsafe impl Sync for GdiInterop {}

static GDI_INTEROP: GdiInterop = GdiInterop { vtbl: vt(&GDI_INTEROP_VTBL) };

static GDI_INTEROP_VTBL: VTable<12> = VTable([
    interop_qi as *const (),
    static_add_ref as *const (),
    static_release as *const (),
    interop_CreateFontFromLOGFONT as *const (),
    logfont::interop_ConvertFontToLOGFONT as *const (),
    logfont::interop_ConvertFontFaceToLOGFONT as *const (),
    interop_CreateFontFaceFromHdc as *const (),
    interop_CreateBitmapRenderTarget as *const (),
    interop1_CreateFontFromLOGFONT as *const (),
    interop1_GetFontSignature_face as *const (),
    interop1_GetFontSignature_font as *const (),
    interop1_GetMatchingFontsByLOGFONT as *const (),
]);

extern "system" fn interop_qi(
    this: *const c_void,
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    query(this, b"dwrite.dll!IDWriteGdiInterop::QueryInterface", &GDI_INTEROP_IIDS, riid, out)
}

/// Records `dwrite.dll!<what>` the first time a program reaches the call
/// site: a call that works leaves nothing else behind, so the ledger
/// would go quiet exactly where a program stops in the middle of a path
/// this DLL answers. Once per site -- what it leaves is the path a
/// program took through this DLL, not a count, and a drawing loop pays
/// one relaxed atomic a call (OBSERVABILITY "Missing-features ledger").
#[macro_export]
macro_rules! reached {
    ($what:expr) => {{
        static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        // A relaxed load once it has been recorded, not a locked
        // exchange: the call is on a drawing loop.
        if !SEEN.load(core::sync::atomic::Ordering::Relaxed)
            && !SEEN.swap(true, core::sync::atomic::Ordering::Relaxed)
        {
            $crate::reached_now($what);
        }
    }};
}

/// `reached!`'s record (ledger kind 9, "reached"): the first call that
/// reached a method, which is a path and not a gap -- nor a call
/// answered S_OK, which `answered` records under a kind of its own. Call it through the macro,
/// which keeps it to the first time.
pub fn reached_now(what: &[u8]) {
    let mut name = [0u8; 96];
    let mut n = 0;
    for &b in b"dwrite.dll!".iter().chain(what) {
        if n == name.len() {
            break;
        }
        name[n] = b;
        n += 1;
    }
    // SAFETY: a valid buffer; the service only reads it.
    unsafe { GalaRecordMissing(name.as_ptr(), n, 9, 0) };
}

/// Writes `object` to `out` if `riid` is one of `iids`. `call` is the
/// name the refusal is recorded under -- the interface whose
/// QueryInterface this is, so that a reader of the ledger knows which
/// object refused, there being a dozen in this DLL and the IID alone
/// saying only what was asked for.
pub fn query(
    object: *const c_void,
    call: &[u8],
    iids: &[Iid],
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    if out.is_null() || riid.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID and output.
    unsafe {
        if *riid == IID_IUNKNOWN || iids.contains(&*riid) {
            *out = object;
            return S_OK;
        }
        *out = core::ptr::null();
        let (name, n) = about(call, &*riid, b"refused");
        missing(&name[..n], 0);
    }
    E_NOINTERFACE
}

/// The DirectWrite interfaces this DLL knows by name, from the public
/// Windows SDK headers (`dwrite.h`, `dwrite_1.h`, `dwrite_2.h` and
/// `dwrite_3.h`): a row about an interface names it as well as its IID,
/// because the IID alone names it only to a reader who already has a
/// list to match it against -- and the reader who needs the row is the
/// one who has not. `IDWriteFont2/3` is one entry because the headers
/// give both interfaces the same IID.
const KNOWN_IIDS: [(Iid, &str); 89] = [
    (
        guid(0xce25f8fd, 0x863b, 0x4d13, [0x96, 0x51, 0xc1, 0xf8, 0x8d, 0xc7, 0x3f, 0xe2]),
        "IDWriteAsyncResult",
    ),
    (
        guid(0x5e5a32a3, 0x8dff, 0x4773, [0x9f, 0xf6, 0x06, 0x96, 0xea, 0xb7, 0x72, 0x67]),
        "IDWriteBitmapRenderTarget",
    ),
    (
        guid(0x791e8298, 0x3ef3, 0x4230, [0x98, 0x80, 0xc9, 0xbd, 0xec, 0xc4, 0x20, 0x64]),
        "IDWriteBitmapRenderTarget1",
    ),
    (
        guid(0xd31fbe17, 0xf157, 0x41a2, [0x8d, 0x24, 0xcb, 0x77, 0x9e, 0x05, 0x60, 0xe8]),
        "IDWriteColorGlyphRunEnumerator",
    ),
    (
        guid(0x7c5f86da, 0xc7a1, 0x4f05, [0xb8, 0xe1, 0x55, 0xa1, 0x79, 0xfe, 0x5a, 0x35]),
        "IDWriteColorGlyphRunEnumerator1",
    ),
    (
        guid(0xb859ee5a, 0xd838, 0x4b5b, [0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48]),
        "IDWriteFactory",
    ),
    (
        guid(0x30572f99, 0xdac6, 0x41db, [0xa1, 0x6e, 0x04, 0x86, 0x30, 0x7e, 0x60, 0x6a]),
        "IDWriteFactory1",
    ),
    (
        guid(0x0439fc60, 0xca44, 0x4994, [0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec]),
        "IDWriteFactory2",
    ),
    (
        guid(0x9a1b41c3, 0xd3bb, 0x466a, [0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65]),
        "IDWriteFactory3",
    ),
    (
        guid(0x4b0b5bd3, 0x0797, 0x4549, [0x8a, 0xc5, 0xfe, 0x91, 0x5c, 0xc5, 0x38, 0x56]),
        "IDWriteFactory4",
    ),
    (
        guid(0x958db99a, 0xbe2a, 0x4f09, [0xaf, 0x7d, 0x65, 0x18, 0x98, 0x03, 0xd1, 0xd3]),
        "IDWriteFactory5",
    ),
    (
        guid(0xf3744d80, 0x21f7, 0x42eb, [0xb3, 0x5d, 0x99, 0x5b, 0xc7, 0x2f, 0xc2, 0x23]),
        "IDWriteFactory6",
    ),
    (
        guid(0x35d0e0b3, 0x9076, 0x4d2e, [0xa0, 0x16, 0xa9, 0x1b, 0x56, 0x8a, 0x06, 0xb4]),
        "IDWriteFactory7",
    ),
    (
        guid(0xacd16696, 0x8c14, 0x4f5d, [0x87, 0x7e, 0xfe, 0x3f, 0xc1, 0xd3, 0x27, 0x37]),
        "IDWriteFont",
    ),
    (
        guid(0xacd16696, 0x8c14, 0x4f5d, [0x87, 0x7e, 0xfe, 0x3f, 0xc1, 0xd3, 0x27, 0x38]),
        "IDWriteFont1",
    ),
    (
        guid(0x29748ed6, 0x8c9c, 0x4a6a, [0xbe, 0x0b, 0xd9, 0x12, 0xe8, 0x53, 0x89, 0x44]),
        "IDWriteFont2/3",
    ),
    (
        guid(0xa84cee02, 0x3eea, 0x4eee, [0xa8, 0x27, 0x87, 0xc1, 0xa0, 0x2a, 0x0f, 0xcc]),
        "IDWriteFontCollection",
    ),
    (
        guid(0x53585141, 0xd9f8, 0x4095, [0x83, 0x21, 0xd7, 0x3c, 0xf6, 0xbd, 0x11, 0x6c]),
        "IDWriteFontCollection1",
    ),
    (
        guid(0x514039c6, 0x4617, 0x4064, [0xbf, 0x8b, 0x92, 0xea, 0x83, 0xe5, 0x06, 0xe0]),
        "IDWriteFontCollection2",
    ),
    (
        guid(0xa4d055a6, 0xf9e3, 0x4e25, [0x93, 0xb7, 0x9e, 0x30, 0x9f, 0x3a, 0xf8, 0xe9]),
        "IDWriteFontCollection3",
    ),
    (
        guid(0xcca920e4, 0x52f0, 0x492b, [0xbf, 0xa8, 0x29, 0xc7, 0x2e, 0xe0, 0xa4, 0x68]),
        "IDWriteFontCollectionLoader",
    ),
    (
        guid(0xb06fe5b9, 0x43ec, 0x4393, [0x88, 0x1b, 0xdb, 0xe4, 0xdc, 0x72, 0xfd, 0xa7]),
        "IDWriteFontDownloadListener",
    ),
    (
        guid(0xb71e6052, 0x5aea, 0x4fa3, [0x83, 0x2e, 0xf6, 0x0d, 0x43, 0x1f, 0x7e, 0x91]),
        "IDWriteFontDownloadQueue",
    ),
    (
        guid(0x5f49804d, 0x7024, 0x4d43, [0xbf, 0xa9, 0xd2, 0x59, 0x84, 0xf5, 0x38, 0x49]),
        "IDWriteFontFace",
    ),
    (
        guid(0xa71efdb4, 0x9fdb, 0x4838, [0xad, 0x90, 0xcf, 0xc3, 0xbe, 0x8c, 0x3d, 0xaf]),
        "IDWriteFontFace1",
    ),
    (
        guid(0xd8b768ff, 0x64bc, 0x4e66, [0x98, 0x2b, 0xec, 0x8e, 0x87, 0xf6, 0x93, 0xf7]),
        "IDWriteFontFace2",
    ),
    (
        guid(0xd37d7598, 0x09be, 0x4222, [0xa2, 0x36, 0x20, 0x81, 0x34, 0x1c, 0xc1, 0xf2]),
        "IDWriteFontFace3",
    ),
    (
        guid(0x27f2a904, 0x4eb8, 0x441d, [0x96, 0x78, 0x05, 0x63, 0xf5, 0x3e, 0x3e, 0x2f]),
        "IDWriteFontFace4",
    ),
    (
        guid(0x98eff3a5, 0xb667, 0x479a, [0xb1, 0x45, 0xe2, 0xfa, 0x5b, 0x9f, 0xdc, 0x29]),
        "IDWriteFontFace5",
    ),
    (
        guid(0xc4b1fe1b, 0x6e84, 0x47d5, [0xb5, 0x4c, 0xa5, 0x97, 0x98, 0x1b, 0x06, 0xad]),
        "IDWriteFontFace6",
    ),
    (
        guid(0x5e7fa7ca, 0xdde3, 0x424c, [0x89, 0xf0, 0x9f, 0xcd, 0x6f, 0xed, 0x58, 0xcd]),
        "IDWriteFontFaceReference",
    ),
    (
        guid(0xc081fe77, 0x2fd1, 0x41ac, [0xa5, 0xa3, 0x34, 0x98, 0x3c, 0x4b, 0xa6, 0x1a]),
        "IDWriteFontFaceReference1",
    ),
    (
        guid(0xefa008f9, 0xf7a1, 0x48bf, [0xb0, 0x5c, 0xf2, 0x24, 0x71, 0x3c, 0xc0, 0xff]),
        "IDWriteFontFallback",
    ),
    (
        guid(0x2397599d, 0xdd0d, 0x4681, [0xbd, 0x6a, 0xf4, 0xf3, 0x1e, 0xaa, 0xde, 0x77]),
        "IDWriteFontFallback1",
    ),
    (
        guid(0xfd882d06, 0x8aba, 0x4fb8, [0xb8, 0x49, 0x8b, 0xe8, 0xb7, 0x3e, 0x14, 0xde]),
        "IDWriteFontFallbackBuilder",
    ),
    (
        guid(0xda20d8ef, 0x812a, 0x4c43, [0x98, 0x02, 0x62, 0xec, 0x4a, 0xbd, 0x7a, 0xdd]),
        "IDWriteFontFamily",
    ),
    (
        guid(0xda20d8ef, 0x812a, 0x4c43, [0x98, 0x02, 0x62, 0xec, 0x4a, 0xbd, 0x7a, 0xdf]),
        "IDWriteFontFamily1",
    ),
    (
        guid(0x3ed49e77, 0xa398, 0x4261, [0xb9, 0xcf, 0xc1, 0x26, 0xc2, 0x13, 0x1e, 0xf3]),
        "IDWriteFontFamily2",
    ),
    (
        guid(0x739d886a, 0xcef5, 0x47dc, [0x87, 0x69, 0x1a, 0x8b, 0x41, 0xbe, 0xbb, 0xb0]),
        "IDWriteFontFile",
    ),
    (
        guid(0x72755049, 0x5ff7, 0x435d, [0x83, 0x48, 0x4b, 0xe9, 0x7c, 0xfa, 0x6c, 0x7c]),
        "IDWriteFontFileEnumerator",
    ),
    (
        guid(0x727cad4e, 0xd6af, 0x4c9e, [0x8a, 0x08, 0xd6, 0x95, 0xb1, 0x1c, 0xaa, 0x49]),
        "IDWriteFontFileLoader",
    ),
    (
        guid(0x6d4865fe, 0x0ab8, 0x4d91, [0x8f, 0x62, 0x5d, 0xd6, 0xbe, 0x34, 0xa3, 0xe0]),
        "IDWriteFontFileStream",
    ),
    (
        guid(0x1a0d8438, 0x1d97, 0x4ec1, [0xae, 0xf9, 0xa2, 0xfb, 0x86, 0xed, 0x6a, 0xcb]),
        "IDWriteFontList",
    ),
    (
        guid(0xda20d8ef, 0x812a, 0x4c43, [0x98, 0x02, 0x62, 0xec, 0x4a, 0xbd, 0x7a, 0xde]),
        "IDWriteFontList1",
    ),
    (
        guid(0xc0763a34, 0x77af, 0x445a, [0xb7, 0x35, 0x08, 0xc3, 0x7b, 0x0a, 0x5b, 0xf5]),
        "IDWriteFontList2",
    ),
    (
        guid(0x1f803a76, 0x6871, 0x48e8, [0x98, 0x7f, 0xb9, 0x75, 0x55, 0x1c, 0x50, 0xf2]),
        "IDWriteFontResource",
    ),
    (
        guid(0x53585141, 0xd9f8, 0x4095, [0x83, 0x21, 0xd7, 0x3c, 0xf6, 0xbd, 0x11, 0x6b]),
        "IDWriteFontSet",
    ),
    (
        guid(0x7e9fda85, 0x6c92, 0x4053, [0xbc, 0x47, 0x7a, 0xe3, 0x53, 0x0d, 0xb4, 0xd3]),
        "IDWriteFontSet1",
    ),
    (
        guid(0xdc7ead19, 0xe54c, 0x43af, [0xb2, 0xda, 0x4e, 0x2b, 0x79, 0xba, 0x3f, 0x7f]),
        "IDWriteFontSet2",
    ),
    (
        guid(0x7c073ef2, 0xa7f4, 0x4045, [0x8c, 0x32, 0x8a, 0xb8, 0xae, 0x64, 0x0f, 0x90]),
        "IDWriteFontSet3",
    ),
    (
        guid(0xeec175fc, 0xbea9, 0x4c86, [0x8b, 0x53, 0xcc, 0xbd, 0xd7, 0xdf, 0x0c, 0x82]),
        "IDWriteFontSet4",
    ),
    (
        guid(0x2f642afe, 0x9c68, 0x4f40, [0xb8, 0xbe, 0x45, 0x74, 0x01, 0xaf, 0xcb, 0x3d]),
        "IDWriteFontSetBuilder",
    ),
    (
        guid(0x3ff7715f, 0x3cdc, 0x4dc6, [0x9b, 0x72, 0xec, 0x56, 0x21, 0xdc, 0xca, 0xfd]),
        "IDWriteFontSetBuilder1",
    ),
    (
        guid(0xee5ba612, 0xb131, 0x463c, [0x8f, 0x4f, 0x31, 0x89, 0xb9, 0x40, 0x1e, 0x45]),
        "IDWriteFontSetBuilder2",
    ),
    (
        guid(0x1edd9491, 0x9853, 0x4299, [0x89, 0x8f, 0x64, 0x32, 0x98, 0x3b, 0x6f, 0x3a]),
        "IDWriteGdiInterop",
    ),
    (
        guid(0x4556be70, 0x3abd, 0x4f70, [0x90, 0xbe, 0x42, 0x17, 0x80, 0xa6, 0xf5, 0x15]),
        "IDWriteGdiInterop1",
    ),
    (
        guid(0x7d97dbf7, 0xe085, 0x42d4, [0x81, 0xe3, 0x6a, 0x88, 0x3b, 0xde, 0xd1, 0x18]),
        "IDWriteGlyphRunAnalysis",
    ),
    (
        guid(0xdc102f47, 0xa12d, 0x4b1c, [0x82, 0x2d, 0x9e, 0x11, 0x7e, 0x33, 0x04, 0x3f]),
        "IDWriteInMemoryFontFileLoader",
    ),
    (
        guid(0x8339fde3, 0x106f, 0x47ab, [0x83, 0x73, 0x1c, 0x62, 0x95, 0xeb, 0x10, 0xb3]),
        "IDWriteInlineObject",
    ),
    (
        guid(0xb2d9f3ec, 0xc9fe, 0x4a11, [0xa2, 0xec, 0xd8, 0x62, 0x08, 0xf7, 0xc0, 0xa2]),
        "IDWriteLocalFontFileLoader",
    ),
    (
        guid(0x08256209, 0x099a, 0x4b34, [0xb8, 0x6d, 0xc2, 0x2b, 0x11, 0x0e, 0x77, 0x71]),
        "IDWriteLocalizedStrings",
    ),
    (
        guid(0x14885cc9, 0xbab0, 0x4f90, [0xb6, 0xed, 0x5c, 0x36, 0x6a, 0x2c, 0xd0, 0x3d]),
        "IDWriteNumberSubstitution",
    ),
    (
        guid(0xeaf3a2da, 0xecf4, 0x4d24, [0xb6, 0x44, 0xb3, 0x4f, 0x68, 0x42, 0x02, 0x4b]),
        "IDWritePixelSnapping",
    ),
    (
        guid(0x68648c83, 0x6ede, 0x46c0, [0xab, 0x46, 0x20, 0x08, 0x3a, 0x88, 0x7f, 0xde]),
        "IDWriteRemoteFontFileLoader",
    ),
    (
        guid(0x4db3757a, 0x2c72, 0x4ed9, [0xb2, 0xb6, 0x1a, 0xba, 0xbe, 0x1a, 0xff, 0x9c]),
        "IDWriteRemoteFontFileStream",
    ),
    (
        guid(0x2f0da53a, 0x2add, 0x47cd, [0x82, 0xee, 0xd9, 0xec, 0x34, 0x68, 0x8e, 0x75]),
        "IDWriteRenderingParams",
    ),
    (
        guid(0x94413cf4, 0xa6fc, 0x4248, [0x8b, 0x50, 0x66, 0x74, 0x34, 0x8f, 0xca, 0xd3]),
        "IDWriteRenderingParams1",
    ),
    (
        guid(0xf9d711c3, 0x9777, 0x40ae, [0x87, 0xe8, 0x3e, 0x5a, 0xf9, 0xbf, 0x09, 0x48]),
        "IDWriteRenderingParams2",
    ),
    (
        guid(0xb7924baa, 0x391b, 0x412a, [0x8c, 0x5c, 0xe4, 0x4c, 0xc2, 0xd8, 0x67, 0xdc]),
        "IDWriteRenderingParams3",
    ),
    (
        guid(0xcfee3140, 0x1157, 0x47ca, [0x8b, 0x85, 0x31, 0xbf, 0xcf, 0x3f, 0x2d, 0x0e]),
        "IDWriteStringList",
    ),
    (
        guid(0x5810cd44, 0x0ca0, 0x4701, [0xb3, 0xfa, 0xbe, 0xc5, 0x18, 0x2a, 0xe4, 0xf6]),
        "IDWriteTextAnalysisSink",
    ),
    (
        guid(0xb0d941a0, 0x85e7, 0x4d8b, [0x9f, 0xd3, 0x5c, 0xed, 0x99, 0x34, 0x48, 0x2a]),
        "IDWriteTextAnalysisSink1",
    ),
    (
        guid(0x688e1a58, 0x5094, 0x47c8, [0xad, 0xc8, 0xfb, 0xce, 0xa6, 0x0a, 0xe9, 0x2b]),
        "IDWriteTextAnalysisSource",
    ),
    (
        guid(0x639cfad8, 0x0fb4, 0x4b21, [0xa5, 0x8a, 0x06, 0x79, 0x20, 0x12, 0x00, 0x09]),
        "IDWriteTextAnalysisSource1",
    ),
    (
        guid(0xb7e6163e, 0x7f46, 0x43b4, [0x84, 0xb3, 0xe4, 0xe6, 0x24, 0x9c, 0x36, 0x5d]),
        "IDWriteTextAnalyzer",
    ),
    (
        guid(0x80dad800, 0xe21f, 0x4e83, [0x96, 0xce, 0xbf, 0xcc, 0xe5, 0x00, 0xdb, 0x7c]),
        "IDWriteTextAnalyzer1",
    ),
    (
        guid(0x553a9ff3, 0x5693, 0x4df7, [0xb5, 0x2b, 0x74, 0x80, 0x6f, 0x7f, 0x2e, 0xb9]),
        "IDWriteTextAnalyzer2",
    ),
    (
        guid(0x9c906818, 0x31d7, 0x4fd3, [0xa1, 0x51, 0x7c, 0x5e, 0x22, 0x5d, 0xb5, 0x5a]),
        "IDWriteTextFormat",
    ),
    (
        guid(0x5f174b49, 0x0d8b, 0x4cfb, [0x8b, 0xca, 0xf1, 0xcc, 0xe9, 0xd0, 0x6c, 0x67]),
        "IDWriteTextFormat1",
    ),
    (
        guid(0xf67e0edd, 0x9e3d, 0x4ecc, [0x8c, 0x32, 0x41, 0x83, 0x25, 0x3d, 0xfe, 0x70]),
        "IDWriteTextFormat2",
    ),
    (
        guid(0x6d3b5641, 0xe550, 0x430d, [0xa8, 0x5b, 0xb7, 0xbf, 0x48, 0xa9, 0x34, 0x27]),
        "IDWriteTextFormat3",
    ),
    (
        guid(0x53737037, 0x6d14, 0x410b, [0x9b, 0xfe, 0x0b, 0x18, 0x2b, 0xb7, 0x09, 0x61]),
        "IDWriteTextLayout",
    ),
    (
        guid(0x9064d822, 0x80a7, 0x465c, [0xa9, 0x86, 0xdf, 0x65, 0xf7, 0x8b, 0x8f, 0xeb]),
        "IDWriteTextLayout1",
    ),
    (
        guid(0x1093c18f, 0x8d5e, 0x43f0, [0xb0, 0x64, 0x09, 0x17, 0x31, 0x1b, 0x52, 0x5e]),
        "IDWriteTextLayout2",
    ),
    (
        guid(0x07ddcd52, 0x020e, 0x4de8, [0xac, 0x33, 0x6c, 0x95, 0x3d, 0x83, 0xf9, 0x2d]),
        "IDWriteTextLayout3",
    ),
    (
        guid(0x05a9bf42, 0x223f, 0x4441, [0xb5, 0xfb, 0x82, 0x63, 0x68, 0x5f, 0x55, 0xe9]),
        "IDWriteTextLayout4",
    ),
    (
        guid(0xef8a8135, 0x5cc6, 0x45fe, [0x88, 0x25, 0xc5, 0xa0, 0x72, 0x4e, 0xb8, 0x19]),
        "IDWriteTextRenderer",
    ),
    (
        guid(0xd3e0e934, 0x22a0, 0x427e, [0xaa, 0xe4, 0x7d, 0x95, 0x74, 0xb5, 0x9d, 0xb1]),
        "IDWriteTextRenderer1",
    ),
    (
        guid(0x55f1112b, 0x1dc2, 0x4b3c, [0x95, 0x41, 0xf4, 0x68, 0x94, 0xed, 0x85, 0xb6]),
        "IDWriteTypography",
    ),
];

/// The name of `g` among the interfaces above.
fn interface_name(g: &Iid) -> Option<&'static str> {
    KNOWN_IIDS.iter().find(|(iid, _)| iid == g).map(|&(_, name)| name)
}

/// The bytes of a GUID in string order (Data1..Data3 little-endian).
const GUID_ORDER: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];

/// `<call>(<interface> {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}): <why>`,
/// the record a call about an interface leaves: the interface's name
/// when this DLL knows it (`KNOWN_IIDS`) and the whole IID either way,
/// never just its first dword -- a dword names an interface only to a
/// reader who already has a list to match it against, and the one who
/// needs the record is the one who has not.
pub fn about(call: &[u8], g: &Iid, why: &[u8]) -> ([u8; 160], usize) {
    let mut text = [0u8; 160];
    let mut n = 0;
    let mut put = |b: u8| {
        if n < text.len() {
            text[n] = b;
            n += 1;
        }
    };
    for &b in call {
        put(b);
    }
    put(b'(');
    if let Some(name) = interface_name(g) {
        for &b in name.as_bytes() {
            put(b);
        }
        put(b' ');
    }
    put(b'{');
    for (i, &b) in GUID_ORDER.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            put(b'-');
        }
        let hex = |v: u8| b"0123456789ABCDEF"[usize::from(v & 15)];
        put(hex(g[b] >> 4));
        put(hex(g[b]));
    }
    put(b'}');
    put(b')');
    put(b':');
    put(b' ');
    for &b in why {
        put(b);
    }
    (text, n)
}

/// AddRef/Release of the static objects: they live for the process.
pub extern "system" fn static_add_ref(_this: *const c_void) -> u32 {
    2
}

pub extern "system" fn static_release(_this: *const c_void) -> u32 {
    1
}

extern "system" fn factory_qi(
    this: *const c_void,
    riid: *const Iid,
    out: *mut *const c_void,
) -> HResult {
    query(this, b"dwrite.dll!IDWriteFactory::QueryInterface", &FACTORY_IIDS, riid, out)
}

/// IDWriteFactory::GetGdiInterop (17): the factory's GDI interop object.
/// Windows gives the same object on every call of a factory, so gala's
/// is the one static object (dwrite_test step 11).
#[allow(non_snake_case)]
extern "system" fn factory_GetGdiInterop(_this: *const c_void, out: *mut *const c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    reached!(b"IDWriteFactory::GetGdiInterop");
    // SAFETY: the caller's output.
    unsafe { *out = (&raw const GDI_INTEROP).cast() };
    S_OK
}

extern "system" fn factory_get_system_font_collection(
    _this: *const c_void,
    out: *mut *const c_void,
    _check_for_updates: i32,
) -> HResult {
    reached!(b"IDWriteFactory::GetSystemFontCollection");
    if out.is_null() {
        return E_POINTER;
    }
    match font::collection() {
        Some(c) => {
            // SAFETY: the caller's output.
            unsafe { *out = c };
            S_OK
        }
        None => {
            // SAFETY: as above.
            unsafe { *out = core::ptr::null() };
            E_FAIL
        }
    }
}

/// CreateCustomFontCollection(loader, key, size, &collection): the
/// loader's files; gala's fonts are static, so a collection of the
/// system's font files is the system collection (Chromium's renderer
/// builds one per family it asks its browser for, which hands it the
/// system's files). Files of other fonts are left out (ledger); with none
/// of gala's: DWRITE_E_FILENOTFOUND.
extern "system" fn factory_create_custom_font_collection(
    this: *const c_void,
    loader: *const c_void,
    key: *const c_void,
    key_size: u32,
    out: *mut *const c_void,
) -> HResult {
    reached!(b"IDWriteFactory::CreateCustomFontCollection");
    if out.is_null() || loader.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's output.
    unsafe { *out = core::ptr::null() };
    match font::custom_collection(this, loader, key, key_size) {
        None => {
            missing(b"dwrite.dll!CreateCustomFontCollection(loader failed)", 0);
            E_FAIL
        }
        Some((collection, ours, others)) => {
            if others > 0 {
                missing(
                    b"dwrite.dll!CreateCustomFontCollection(not a gala font)",
                    u64::from(others),
                );
            }
            if ours == 0 {
                return DWRITE_E_FILENOTFOUND;
            }
            // SAFETY: as above.
            unsafe { *out = collection };
            S_OK
        }
    }
}

/// Register/UnregisterFontCollectionLoader and FontFileLoader: accepted
/// (the loaders are only used by the custom collections and files that
/// are not supported yet, which say so themselves).
extern "system" fn factory_register_loader(_this: *const c_void, loader: *const c_void) -> HResult {
    reached!(b"IDWriteFactory::Register/UnregisterLoader");
    if loader.is_null() { E_INVALIDARG } else { S_OK }
}

/// CreateFontFileReference(path, write time, &file): a reference to the
/// file at `path`, whatever is in it. Measured on Windows: the call
/// opens the path and nothing more -- a file that is not there is
/// DWRITE_E_FILENOTFOUND, one that cannot be opened (a directory)
/// DWRITE_E_FILEACCESS and a null path E_INVALIDARG, and every other
/// file is a reference, its contents answered for by `Analyze` and
/// `CreateFontFace`. The file name decides nothing (a font under any
/// name is taken), and the last write time is not read: gala keeps the
/// file by its path, as the local loader does.
extern "system" fn factory_create_font_file_reference(
    _this: *const c_void,
    path: *const u16,
    _write_time: *const u64,
    out: *mut *const c_void,
) -> HResult {
    reached!(b"IDWriteFactory::CreateFontFileReference");
    if path.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY (both): the caller's output, written before the answer so
    // that a refusal leaves a defined value and not what was there.
    unsafe { *out = core::ptr::null() };
    match font::file_by_path(path) {
        Ok(f) => {
            // SAFETY: as above.
            unsafe { *out = f };
            S_OK
        }
        Err(hr) => hr,
    }
}

/// CreateCustomFontFileReference(key, size, loader, &file): the file of
/// the system font whose contents the loader's stream serves (read now;
/// gala's font objects are static), else DWRITE_E_FILENOTFOUND (ledger).
extern "system" fn factory_create_custom_font_file_reference(
    _this: *const c_void,
    key: *const c_void,
    key_size: u32,
    loader: *const c_void,
    out: *mut *const c_void,
) -> HResult {
    reached!(b"IDWriteFactory::CreateCustomFontFileReference");
    if out.is_null() || loader.is_null() {
        return E_INVALIDARG;
    }
    match font::file_from_loader(key, key_size, loader) {
        Some(file) => {
            // SAFETY: the caller's output.
            unsafe { *out = file };
            S_OK
        }
        None => {
            missing(b"dwrite.dll!CreateCustomFontFileReference(not a gala font)", 0);
            // SAFETY: as above.
            unsafe { *out = core::ptr::null() };
            DWRITE_E_FILENOTFOUND
        }
    }
}

/// CreateFontFace(face type, files, &file, face index, simulations,
/// &face): the face of a font file. The file's contents decide what
/// faces it can give (`font::face_for_file`); a simulation is taken and
/// not applied, which leaves the program its text in the face's own
/// weight rather than no face at all, and says so.
extern "system" fn factory_create_font_face(
    _this: *const c_void,
    face_type: u32,
    files: u32,
    file_list: *const *const c_void,
    index: u32,
    simulations: u32,
    out: *mut *const c_void,
) -> HResult {
    reached!(b"IDWriteFactory::CreateFontFace");
    if out.is_null() || file_list.is_null() || files != 1 {
        // Windows: E_INVALIDARG for no file at all (measured). A face
        // of more than one file is a Type 1 font, which gala has not.
        if files > 1 {
            missing(b"dwrite.dll!CreateFontFace(a face of more than one file)", u64::from(files));
        }
        return E_INVALIDARG;
    }
    // SAFETY (both): the caller's one-file array and output; the output
    // is written first, so a refusal leaves a defined value behind.
    unsafe { *out = core::ptr::null() };
    let first = unsafe { *file_list };
    if simulations != 0 {
        missing(
            b"dwrite.dll!CreateFontFace(no bold or oblique simulation)",
            u64::from(simulations),
        );
    }
    match font::face_for_file(first, face_type, index) {
        Ok(face) => {
            // SAFETY: as above.
            unsafe { *out = face };
            S_OK
        }
        Err(hr) => hr,
    }
}

/// The methods not implemented yet (they all return an HRESULT; the
/// caller's arguments are left alone, outputs included); each reports
/// its own name, interface and all, which is the one the header gives
/// it. A slot that exists and says so is the point: a program that
/// asked for IDWriteFactory7 and called a method of it would otherwise
/// read a word past the end of the vtable and call it.
macro_rules! not_impl {
    ($($name:ident as $shown:literal)*) => {
        $(
            #[allow(non_snake_case)]
            extern "system" fn $name(_this: *const c_void) -> HResult {
                missing(concat!("dwrite.dll!", $shown).as_bytes(), 0);
                E_NOTIMPL
            }
        )*
    };
}

not_impl! {
    factory1_GetEudcFontCollection as "IDWriteFactory1::GetEudcFontCollection"
    factory1_CreateCustomRenderingParams as "IDWriteFactory1::CreateCustomRenderingParams"
    factory2_GetSystemFontFallback as "IDWriteFactory2::GetSystemFontFallback"
    factory2_CreateFontFallbackBuilder as "IDWriteFactory2::CreateFontFallbackBuilder"
    factory2_TranslateColorGlyphRun as "IDWriteFactory2::TranslateColorGlyphRun"
    factory2_CreateCustomRenderingParams as "IDWriteFactory2::CreateCustomRenderingParams"
    factory2_CreateGlyphRunAnalysis as "IDWriteFactory2::CreateGlyphRunAnalysis"
    factory3_CreateGlyphRunAnalysis as "IDWriteFactory3::CreateGlyphRunAnalysis"
    factory3_CreateCustomRenderingParams as "IDWriteFactory3::CreateCustomRenderingParams"
    factory3_CreateFontFaceReference_file as "IDWriteFactory3::CreateFontFaceReference(file)"
    factory3_CreateFontFaceReference_path as "IDWriteFactory3::CreateFontFaceReference(path)"
    factory3_GetSystemFontSet as "IDWriteFactory3::GetSystemFontSet"
    factory3_CreateFontSetBuilder as "IDWriteFactory3::CreateFontSetBuilder"
    factory3_CreateFontCollectionFromFontSet as "IDWriteFactory3::CreateFontCollectionFromFontSet"
    factory3_GetSystemFontCollection as "IDWriteFactory3::GetSystemFontCollection"
    factory3_GetFontDownloadQueue as "IDWriteFactory3::GetFontDownloadQueue"
    factory4_TranslateColorGlyphRun as "IDWriteFactory4::TranslateColorGlyphRun"
    factory4_ComputeGlyphOrigins_baseline as "IDWriteFactory4::ComputeGlyphOrigins(baseline)"
    factory4_ComputeGlyphOrigins_measuring as "IDWriteFactory4::ComputeGlyphOrigins(measuring)"
    factory5_CreateFontSetBuilder as "IDWriteFactory5::CreateFontSetBuilder"
    factory5_CreateInMemoryFontFileLoader as "IDWriteFactory5::CreateInMemoryFontFileLoader"
    factory5_CreateHttpFontFileLoader as "IDWriteFactory5::CreateHttpFontFileLoader"
    factory5_AnalyzeContainerType as "IDWriteFactory5::AnalyzeContainerType"
    factory5_UnpackFontFile as "IDWriteFactory5::UnpackFontFile"
    factory6_CreateFontFaceReference as "IDWriteFactory6::CreateFontFaceReference"
    factory6_CreateFontResource as "IDWriteFactory6::CreateFontResource"
    factory6_GetSystemFontSet as "IDWriteFactory6::GetSystemFontSet"
    factory6_GetSystemFontCollection as "IDWriteFactory6::GetSystemFontCollection"
    factory6_CreateFontCollectionFromFontSet as "IDWriteFactory6::CreateFontCollectionFromFontSet"
    factory6_CreateFontSetBuilder as "IDWriteFactory6::CreateFontSetBuilder"
    factory6_CreateTextFormat as "IDWriteFactory6::CreateTextFormat"
    factory7_GetSystemFontSet as "IDWriteFactory7::GetSystemFontSet"
    factory7_GetSystemFontCollection as "IDWriteFactory7::GetSystemFontCollection"
    interop_CreateFontFromLOGFONT as "IDWriteGdiInterop::CreateFontFromLOGFONT"
    interop_CreateFontFaceFromHdc as "IDWriteGdiInterop::CreateFontFaceFromHdc"
    interop_CreateBitmapRenderTarget as "IDWriteGdiInterop::CreateBitmapRenderTarget"
    interop1_CreateFontFromLOGFONT as "IDWriteGdiInterop1::CreateFontFromLOGFONT(collection)"
    interop1_GetFontSignature_face as "IDWriteGdiInterop1::GetFontSignature(face)"
    interop1_GetFontSignature_font as "IDWriteGdiInterop1::GetFontSignature(font)"
    interop1_GetMatchingFontsByLOGFONT as "IDWriteGdiInterop1::GetMatchingFontsByLOGFONT"
}

/// DWriteCreateFactory(factoryType, iid, **factory): the process's
/// factory, for IDWriteFactory, the revisions after it (IDWriteFactory1
/// through 7) or IUnknown -- the same object for every one of them, as
/// Windows gives.
#[unsafe(no_mangle)]
pub extern "system" fn DWriteCreateFactory(
    factory_type: u32,
    iid: *const Iid,
    factory: *mut *const c_void,
) -> HResult {
    if factory.is_null() || iid.is_null() {
        return E_POINTER;
    }
    if factory_type > 1 {
        // SAFETY: the caller's output.
        unsafe { *factory = core::ptr::null() };
        return E_INVALIDARG;
    }
    let r = query(
        (&raw const FACTORY).cast(),
        b"dwrite.dll!DWriteCreateFactory",
        &FACTORY_IIDS,
        iid,
        factory,
    );
    if r != S_OK {
        // SAFETY: the caller's IID, which query() read as well.
        let (name, n) =
            unsafe { about(b"dwrite.dll!DWriteCreateFactory", &*iid, b"no such interface") };
        missing(&name[..n], 0);
    }
    r
}

/// The DLL entry point: nothing to set up.
#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup(_instance: usize, _reason: u32, _reserved: usize) -> i32 {
    1
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
