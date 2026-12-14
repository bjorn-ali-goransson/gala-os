//! OleCreatePictureIndirect (#419): the standard picture object
//! (StdPicture), as documented for it and for IPicture, with the details
//! measured on Windows: a null description makes a picture of type
//! PICTYPE_UNINITIALIZED (-1) whose handle and size are 0, as does none
//! of the description's fields but its type; PICTYPE_UNINITIALIZED
//! asked for, and any type that is not one of the five, is E_UNEXPECTED;
//! a metafile without a handle is E_FAIL, while a bitmap handle that is
//! no bitmap is taken and measures 0 wide. The size is HIMETRIC:
//! a bitmap's and an icon's pixels at the screen's pixels per inch
//! (`pixels x 2540 / dpi`, rounded as MulDiv rounds), a Windows
//! metafile's extent in the description at 1440 to the inch. Attributes
//! are 0 for a bitmap and for a picture with none, PICTURE_TRANSPARENT
//! for an icon, and both it and PICTURE_SCALABLE for the metafiles.
//! KeepOriginalFormat is FALSE and put_KeepOriginalFormat is E_FAIL
//! (Windows' answer for a picture that was not loaded from a stream,
//! which is every picture made this way); PictureChanged and set_hPal
//! are S_OK; Render without a device context is E_INVALIDARG;
//! SelectPicture hands back the device context the picture was in
//! before (none, at first) and the bitmap that was in the one it is
//! given, and get_CurDC then names that one. Where the caller passes no
//! place to put the object, and where it names no interface, Windows
//! reads the pointer it was given and faults; gala refuses with
//! E_POINTER and E_INVALIDARG, as it does for OleCreateFontIndirect.
//! Interfaces: IUnknown and IPicture. Windows' object also answers
//! IPictureDisp, IDispatch, IPersistStream and IConnectionPointContainer;
//! gala's has none of them and records each one asked for, so that the
//! ledger names the first program to want one.
//!
//! Office's osfshared.dll imports it by ordinal, and Word's exit path
//! calls into that DLL.

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

use super::font::{proc_of, screen_dpi};
use super::{E_INVALIDARG, HResult, S_OK, alloc_zeroed, free, missing, put};

const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
const E_POINTER: HResult = 0x8000_4003u32 as i32;
const E_FAIL: HResult = 0x8000_4005u32 as i32;
const E_UNEXPECTED: HResult = 0x8000_ffffu32 as i32;

type Guid = [u8; 16];
const IID_IUNKNOWN: Guid = [0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
/// {7BF80980-BF32-101A-8BBA-00AA00300CAB}
const IID_IPICTURE: Guid = [
    0x80, 0x09, 0xf8, 0x7b, 0x32, 0xbf, 0x1a, 0x10, 0x8b, 0xbb, 0x00, 0xaa, 0x00, 0x30, 0x0c, 0xab,
];

/// PICTYPE_*.
const UNINITIALIZED: i16 = -1;
const NONE: i16 = 0;
const BITMAP: i16 = 1;
const METAFILE: i16 = 2;
const ICON: i16 = 3;
const ENHMETAFILE: i16 = 4;

/// PICTURE_SCALABLE and PICTURE_TRANSPARENT.
const SCALABLE: u32 = 1;
const TRANSPARENT: u32 = 2;

/// A Windows metafile's extent is in units of 1/1440 inch.
const TWIPS_PER_INCH: i32 = 1440;
const HIMETRIC_PER_INCH: i32 = 2540;

/// PICTDESC. The union after the handle is the palette of a bitmap or
/// the extent of a Windows metafile; both are read through `rest`.
#[repr(C)]
pub struct PictDesc {
    size: u32,
    kind: u32,
    handle: usize,
    rest: Rest,
}

#[repr(C)]
pub union Rest {
    pal: usize,
    ext: [i32; 2],
}

/// BITMAP, as GetObjectW fills it in.
#[repr(C)]
struct BitmapInfo {
    kind: i32,
    width: i32,
    height: i32,
    width_bytes: i32,
    planes: u16,
    bits_pixel: u16,
    bits: *mut c_void,
}

/// ICONINFO.
#[repr(C)]
struct IconInfo {
    icon: i32,
    x_hotspot: u32,
    y_hotspot: u32,
    mask: usize,
    colour: usize,
}

#[repr(C)]
struct Picture {
    vtable: *const *const (),
    refs: AtomicU32,
    kind: i16,
    own: bool,
    handle: usize,
    pal: usize,
    width: i32,
    height: i32,
    cur_dc: usize,
}

struct VTable([*const (); 17]);
// SAFETY: function addresses only.
unsafe impl Sync for VTable {}

static VTABLE: VTable = VTable([
    query as *const (),
    add_ref as *const (),
    release as *const (),
    get_handle as *const (),
    get_hpal as *const (),
    get_type as *const (),
    get_width as *const (),
    get_height as *const (),
    render as *const (),
    set_hpal as *const (),
    get_cur_dc as *const (),
    select_picture as *const (),
    get_keep_original_format as *const (),
    put_keep_original_format as *const (),
    picture_changed as *const (),
    save_as_file as *const (),
    get_attributes as *const (),
]);

fn this<'a>(p: *mut Picture) -> &'a mut Picture {
    // SAFETY: a picture object of ours.
    unsafe { &mut *p }
}

/// MulDiv: `a * b / c` rounded to nearest, which is how Windows turns
/// pixels into HIMETRIC.
fn mul_div(a: i32, b: i32, c: i32) -> i32 {
    if c == 0 {
        return 0;
    }
    let (a, b, c) = (i64::from(a), i64::from(b), i64::from(c));
    let n = a * b;
    let half = c / 2;
    let r = if (n < 0) == (c < 0) { (n + half) / c } else { (n - half) / c };
    i32::try_from(r).unwrap_or(0)
}

/// A bitmap's size in pixels, or none if the handle is no bitmap.
fn bitmap_size(handle: usize) -> Option<(i32, i32)> {
    let get_object = proc_of("gdi32.dll", c"GetObjectW");
    if get_object == 0 || handle == 0 {
        return None;
    }
    let mut info = BitmapInfo {
        kind: 0,
        width: 0,
        height: 0,
        width_bytes: 0,
        planes: 0,
        bits_pixel: 0,
        bits: core::ptr::null_mut(),
    };
    // SAFETY: GetObjectW's signature, with a BITMAP of its own size.
    let n = unsafe {
        let get_object: extern "system" fn(usize, i32, *mut c_void) -> i32 =
            core::mem::transmute(get_object);
        get_object(
            handle,
            i32::try_from(size_of::<BitmapInfo>()).unwrap_or(0),
            (&raw mut info).cast(),
        )
    };
    if n == 0 { None } else { Some((info.width, info.height)) }
}

/// An icon's size in pixels, from the bitmaps it is made of (a mask
/// without a colour bitmap holds the image below the mask, so it is
/// twice as tall as the icon).
fn icon_size(handle: usize) -> Option<(i32, i32)> {
    let get_info = proc_of("user32.dll", c"GetIconInfo");
    if get_info == 0 || handle == 0 {
        return None;
    }
    let mut info = IconInfo { icon: 0, x_hotspot: 0, y_hotspot: 0, mask: 0, colour: 0 };
    // SAFETY: GetIconInfo's signature, with an ICONINFO of ours.
    let ok = unsafe {
        let get_info: extern "system" fn(usize, *mut IconInfo) -> i32 =
            core::mem::transmute(get_info);
        get_info(handle, &raw mut info)
    };
    if ok == 0 {
        return None;
    }
    let size = if info.colour != 0 {
        bitmap_size(info.colour)
    } else {
        bitmap_size(info.mask).map(|(w, h)| (w, h / 2))
    };
    let delete = proc_of("gdi32.dll", c"DeleteObject");
    if delete != 0 {
        // SAFETY: DeleteObject's signature; the bitmaps GetIconInfo made
        // for us, which its documentation says to delete.
        let delete: extern "system" fn(usize) -> i32 = unsafe { core::mem::transmute(delete) };
        for h in [info.mask, info.colour] {
            if h != 0 {
                delete(h);
            }
        }
    }
    size
}

/// Pixels to HIMETRIC at the screen's resolution.
fn himetric(width: i32, height: i32) -> (i32, i32) {
    let dpi = screen_dpi();
    (mul_div(width, HIMETRIC_PER_INCH, dpi), mul_div(height, HIMETRIC_PER_INCH, dpi))
}

/// OleCreatePictureIndirect(lpPictDesc, riid, fOwn, lplpvObj).
#[unsafe(no_mangle)]
pub extern "system" fn OleCreatePictureIndirect(
    desc: *const PictDesc,
    iid: *const Guid,
    own: i32,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, core::ptr::null_mut());
    if iid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's IID.
    let id = unsafe { *iid };
    if id != IID_IUNKNOWN && id != IID_IPICTURE {
        missing(
            b"oleaut32.dll!OleCreatePictureIndirect(an interface StdPicture has not)",
            u64::from(u32::from_le_bytes([id[0], id[1], id[2], id[3]])),
        );
        return E_NOINTERFACE;
    }
    let mut p = Picture {
        vtable: VTABLE.0.as_ptr(),
        refs: AtomicU32::new(1),
        kind: UNINITIALIZED,
        own: own != 0,
        handle: 0,
        pal: 0,
        width: 0,
        height: 0,
        cur_dc: 0,
    };
    if !desc.is_null() {
        // SAFETY: the caller's PICTDESC. Its cbSizeofstruct is not
        // checked, as on Windows (0 and a size of its own both pass).
        let d = unsafe { &*desc };
        let kind = i16::try_from(d.kind as i32).unwrap_or(i16::MIN);
        p.kind = kind;
        p.handle = d.handle;
        match kind {
            NONE => {}
            BITMAP => {
                // SAFETY: the bitmap arm of the union.
                p.pal = unsafe { d.rest.pal };
                if let Some((w, h)) = bitmap_size(d.handle) {
                    (p.width, p.height) = himetric(w, h);
                }
            }
            ICON => {
                if let Some((w, h)) = icon_size(d.handle) {
                    (p.width, p.height) = himetric(w, h);
                }
            }
            METAFILE | ENHMETAFILE => {
                if d.handle == 0 {
                    return E_FAIL;
                }
                if kind == METAFILE {
                    // SAFETY: the metafile arm of the union.
                    let ext = unsafe { d.rest.ext };
                    p.width = mul_div(ext[0], HIMETRIC_PER_INCH, TWIPS_PER_INCH);
                    p.height = mul_div(ext[1], HIMETRIC_PER_INCH, TWIPS_PER_INCH);
                } else {
                    // The frame is in the metafile's own header, which
                    // gala has no call to read: the picture is made, and
                    // says it does not know how big it is.
                    missing(b"oleaut32.dll!StdPicture(the size of an enhanced metafile)", 0);
                }
            }
            _ => return E_UNEXPECTED,
        }
    }
    let block = alloc_zeroed(size_of::<Picture>()).cast::<Picture>();
    if block.is_null() {
        return super::E_OUTOFMEMORY;
    }
    // SAFETY: a new block of a Picture's size.
    unsafe { block.write(p) };
    put(out, block.cast());
    S_OK
}

extern "system" fn query(p: *mut Picture, iid: *const Guid, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID.
    let id = unsafe { *iid };
    if id == IID_IUNKNOWN || id == IID_IPICTURE {
        add_ref(p);
        put(out, p.cast());
        return S_OK;
    }
    put(out, core::ptr::null_mut());
    missing(
        b"oleaut32.dll!StdPicture::QueryInterface",
        u64::from(u32::from_le_bytes([id[0], id[1], id[2], id[3]])),
    );
    E_NOINTERFACE
}

extern "system" fn add_ref(p: *mut Picture) -> u32 {
    this(p).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "system" fn release(p: *mut Picture) -> u32 {
    let left = this(p).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        let picture = this(p);
        if picture.own && picture.handle != 0 {
            match picture.kind {
                BITMAP => {
                    let delete = proc_of("gdi32.dll", c"DeleteObject");
                    if delete != 0 {
                        // SAFETY: DeleteObject's signature; our bitmap.
                        let delete: extern "system" fn(usize) -> i32 =
                            unsafe { core::mem::transmute(delete) };
                        delete(picture.handle);
                    }
                }
                ICON => {
                    let destroy = proc_of("user32.dll", c"DestroyIcon");
                    if destroy != 0 {
                        // SAFETY: DestroyIcon's signature; our icon.
                        let destroy: extern "system" fn(usize) -> i32 =
                            unsafe { core::mem::transmute(destroy) };
                        destroy(picture.handle);
                    }
                }
                METAFILE | ENHMETAFILE => {
                    // gala has no metafiles, so there is nothing to free
                    // and the handle outlives the picture that owned it.
                    missing(b"oleaut32.dll!StdPicture(freeing an owned metafile)", 0);
                }
                _ => {}
            }
        }
        free(p.cast());
    }
    left
}

extern "system" fn get_handle(p: *mut Picture, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, this(p).handle as u32);
    S_OK
}

extern "system" fn get_hpal(p: *mut Picture, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, this(p).pal as u32);
    S_OK
}

extern "system" fn get_type(p: *mut Picture, out: *mut i16) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, this(p).kind);
    S_OK
}

extern "system" fn get_width(p: *mut Picture, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, this(p).width);
    S_OK
}

extern "system" fn get_height(p: *mut Picture, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, this(p).height);
    S_OK
}

/// Render(hdc, x, y, cx, cy, xSrc, ySrc, cxSrc, cySrc, prcWBounds): the
/// picture into the rectangle given. A bitmap is stretched there and an
/// icon drawn at that size; the source rectangle is HIMETRIC, measured
/// from the picture's bottom left as IPicture does.
#[allow(clippy::too_many_arguments)]
extern "system" fn render(
    p: *mut Picture,
    dc: usize,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    x_src: i32,
    y_src: i32,
    cx_src: i32,
    cy_src: i32,
    _bounds: *const c_void,
) -> HResult {
    if dc == 0 {
        return E_INVALIDARG;
    }
    let picture = this(p);
    match picture.kind {
        BITMAP => {
            let (create, select, delete_dc, stretch) = (
                proc_of("gdi32.dll", c"CreateCompatibleDC"),
                proc_of("gdi32.dll", c"SelectObject"),
                proc_of("gdi32.dll", c"DeleteDC"),
                proc_of("gdi32.dll", c"StretchBlt"),
            );
            let Some((pixels_w, pixels_h)) = bitmap_size(picture.handle) else {
                return E_FAIL;
            };
            if create == 0 || select == 0 || delete_dc == 0 || stretch == 0 {
                missing(b"oleaut32.dll!StdPicture::Render(gdi32 has no blitter)", 0);
                return E_FAIL;
            }
            // SAFETY: the four documented signatures.
            unsafe {
                let create: extern "system" fn(usize) -> usize = core::mem::transmute(create);
                let select: extern "system" fn(usize, usize) -> usize =
                    core::mem::transmute(select);
                let delete_dc: extern "system" fn(usize) -> i32 = core::mem::transmute(delete_dc);
                let stretch: extern "system" fn(
                    usize,
                    i32,
                    i32,
                    i32,
                    i32,
                    usize,
                    i32,
                    i32,
                    i32,
                    i32,
                    u32,
                ) -> i32 = core::mem::transmute(stretch);
                let mem = create(dc);
                if mem == 0 {
                    return E_FAIL;
                }
                let old = select(mem, picture.handle);
                // HIMETRIC from the bottom left to pixels from the top
                // left: the source height is given upwards (negative).
                let (full_w, full_h) = (picture.width.max(1), picture.height.max(1));
                let sx = mul_div(x_src, pixels_w, full_w);
                let sw = mul_div(cx_src, pixels_w, full_w);
                let sh = mul_div(cy_src, pixels_h, full_h);
                let sy = pixels_h - mul_div(y_src, pixels_h, full_h);
                const SRCCOPY: u32 = 0x00cc_0020;
                let ok = stretch(dc, x, y, cx, cy, mem, sx, sy, sw, -sh, SRCCOPY);
                if old != 0 {
                    select(mem, old);
                }
                delete_dc(mem);
                if ok == 0 { E_FAIL } else { S_OK }
            }
        }
        ICON => {
            let draw = proc_of("user32.dll", c"DrawIconEx");
            if draw == 0 {
                missing(b"oleaut32.dll!StdPicture::Render(user32 has no DrawIconEx)", 0);
                return E_FAIL;
            }
            // SAFETY: DrawIconEx's signature.
            let ok = unsafe {
                let draw: extern "system" fn(
                    usize,
                    i32,
                    i32,
                    usize,
                    i32,
                    i32,
                    u32,
                    usize,
                    u32,
                ) -> i32 = core::mem::transmute(draw);
                const DI_NORMAL: u32 = 3;
                draw(dc, x, y, picture.handle, cx, cy, 0, 0, DI_NORMAL)
            };
            if ok == 0 { E_FAIL } else { S_OK }
        }
        NONE | UNINITIALIZED => S_OK,
        _ => {
            missing(b"oleaut32.dll!StdPicture::Render(a metafile)", 0);
            E_FAIL
        }
    }
}

extern "system" fn set_hpal(p: *mut Picture, pal: u32) -> HResult {
    this(p).pal = pal as usize;
    S_OK
}

extern "system" fn get_cur_dc(p: *mut Picture, out: *mut usize) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, this(p).cur_dc);
    S_OK
}

/// SelectPicture(hdcIn, phdcOut, phbmpOut): the picture's bitmap into
/// the device context given, handing back the one the picture was in
/// before and the bitmap that leaves `hdcIn`.
extern "system" fn select_picture(
    p: *mut Picture,
    dc_in: usize,
    dc_out: *mut usize,
    bitmap_out: *mut u32,
) -> HResult {
    let picture = this(p);
    if picture.kind != BITMAP {
        missing(
            b"oleaut32.dll!StdPicture::SelectPicture(a picture that is no bitmap)",
            u64::from(picture.kind.unsigned_abs()),
        );
        return E_FAIL;
    }
    let select = proc_of("gdi32.dll", c"SelectObject");
    if select == 0 || dc_in == 0 {
        return E_FAIL;
    }
    // SAFETY: SelectObject's signature; our bitmap into the caller's DC.
    let old = unsafe {
        let select: extern "system" fn(usize, usize) -> usize = core::mem::transmute(select);
        select(dc_in, picture.handle)
    };
    if !dc_out.is_null() {
        put(dc_out, picture.cur_dc);
    }
    if !bitmap_out.is_null() {
        put(bitmap_out, old as u32);
    }
    picture.cur_dc = dc_in;
    S_OK
}

extern "system" fn get_keep_original_format(p: *mut Picture, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let _ = this(p);
    put(out, 0);
    S_OK
}

/// Windows refuses this for a picture that was not loaded from a stream,
/// which is every picture OleCreatePictureIndirect makes.
extern "system" fn put_keep_original_format(_p: *mut Picture, _keep: i32) -> HResult {
    E_FAIL
}

extern "system" fn picture_changed(_p: *mut Picture) -> HResult {
    S_OK
}

extern "system" fn save_as_file(
    _p: *mut Picture,
    _stream: *mut c_void,
    _copy: i32,
    _written: *mut i32,
) -> HResult {
    missing(b"oleaut32.dll!StdPicture::SaveAsFile", 0);
    super::E_NOTIMPL
}

extern "system" fn get_attributes(p: *mut Picture, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(
        out,
        match this(p).kind {
            ICON => TRANSPARENT,
            METAFILE | ENHMETAFILE => SCALABLE | TRANSPARENT,
            _ => 0,
        },
    );
    S_OK
}
