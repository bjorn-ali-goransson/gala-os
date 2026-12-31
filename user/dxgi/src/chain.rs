//! Swap chains for DirectComposition (IDXGIFactory2::
//! CreateSwapChainForComposition) over gala's software Direct3D 11
//! (ARCHITECTURE "Direct3D 11 in software"): flip model, their buffers
//! textures of the program's device. The textures a program holds stay
//! what they are and their memory goes round (`Pixels::exchange`): buffer
//! 0 is always the one to draw into, the picture presented last is in the
//! last. What the answers are held against is `dcomp_test` on Windows.

use alloc::vec::Vec;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::com::{
    Bits, ComRef, E_NOINTERFACE, Guid, HResult, Header, IID_GALA_CHAIN, IID_GALA_PIXELS,
    IID_IUNKNOWN, Obj, Pixels, Rect, S_OK, Shown, VTable, add_ref, answered, around, gap, give,
    guid, intersect, is_empty, put, query, read, release,
};
use crate::{DXGI_ERROR_INVALID_CALL, DXGI_ERROR_UNSUPPORTED, E_INVALIDARG};

const IID_OBJECT: Guid = crate::INTERFACES[1];
const IID_SUBOBJECT: Guid =
    guid(0x3d3e_0379, 0xf9de, 0x4d58, [0xbb, 0x6c, 0x18, 0xd6, 0x29, 0x92, 0xf1, 0xa6]);
const IID_CHAIN: Guid =
    guid(0x310d_36a0, 0xd2e7, 0x4c0a, [0xaa, 0x04, 0x6a, 0x9d, 0x23, 0xb8, 0x88, 0x6a]);
const IID_CHAIN1: Guid =
    guid(0x790a_45f7, 0x0d42, 0x4876, [0x98, 0x3a, 0x0a, 0x55, 0xcf, 0xe6, 0xf4, 0xaa]);

const USAGE_RENDER_TARGET: u32 = 0x20;
const BIND_RENDER_TARGET: u32 = 0x20;
/// DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL and FLIP_DISCARD.
const FLIP: core::ops::RangeInclusive<u32> = 3..=4;
const PRESENT_TEST: u32 = 1;

/// DXGI_SWAP_CHAIN_DESC1.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Desc1 {
    width: u32,
    height: u32,
    format: u32,
    stereo: i32,
    samples: u32,
    quality: u32,
    usage: u32,
    count: u32,
    scaling: u32,
    effect: u32,
    alpha: u32,
    flags: u32,
}

/// DXGI_SWAP_CHAIN_DESC.
#[repr(C)]
struct Desc {
    width: u32,
    height: u32,
    refresh: [u32; 2],
    format: u32,
    scanline: u32,
    scaling: u32,
    samples: u32,
    quality: u32,
    usage: u32,
    count: u32,
    window: usize,
    windowed: i32,
    effect: u32,
    flags: u32,
}

/// DXGI_PRESENT_PARAMETERS.
#[repr(C)]
#[derive(Clone, Copy)]
struct Parameters {
    dirty: u32,
    rects: *const Rect,
    scroll: *const Rect,
    offset: *const [i32; 2],
}

/// A buffer: its texture, gala's face of it, and the rectangle in which
/// its picture may differ from the one presented last.
struct Buffer {
    texture: ComRef,
    pixels: ComRef,
    differs: Rect,
}

#[repr(C)]
struct SwapChain {
    hdr: Header,
    /// gala's own face (`com::Chain`).
    face: *const (),
    device: ComRef,
    presents: AtomicU32,
    /// A swap chain belongs to one thread at a time (dxgi.h's rule).
    s: core::cell::UnsafeCell<State>,
}

struct State {
    desc: Desc1,
    buffers: Vec<Buffer>,
    /// The last buffer holds a picture that was presented.
    presented: bool,
    shown: Option<Shown>,
    with: usize,
}

const FACE_AT: usize = core::mem::offset_of!(SwapChain, face);

fn chain(this: Obj) -> &'static SwapChain {
    // SAFETY: one of our swap chains, by its first face.
    unsafe { &*(this as *const SwapChain) }
}

#[allow(clippy::mut_from_ref)]
fn state(this: Obj) -> &'static mut State {
    // SAFETY: as above; one thread at a time is in a swap chain, and no
    // caller keeps the reference over a call out.
    unsafe { &mut *chain(this).s.get() }
}

/// `desc`'s buffers, made by the program's device.
fn buffers(device: &ComRef, desc: &Desc1) -> Result<Vec<Buffer>, HResult> {
    let bind = if desc.usage & USAGE_RENDER_TARGET != 0 { BIND_RENDER_TARGET } else { 0 };
    let texture = [desc.width, desc.height, 1, 1, desc.format, 1, 0, 0, bind, 0, 0];
    let mut out = Vec::new();
    out.try_reserve_exact(desc.count as usize).map_err(|_| crate::com::E_OUTOFMEMORY)?;
    for _ in 0..desc.count {
        const CREATE_TEXTURE2D: usize = 5;
        // SAFETY: the vtable of an ID3D11Device (asked for by its IID).
        let create: extern "system" fn(Obj, *const u32, *const u8, *mut Obj) -> HResult = unsafe {
            core::mem::transmute(*(*(device.0 as *const *const *const ())).add(CREATE_TEXTURE2D))
        };
        let mut t = null_mut();
        let r = create(device.0, texture.as_ptr(), core::ptr::null(), &mut t);
        if r != S_OK {
            return Err(r);
        }
        let texture = ComRef(t);
        let Some(pixels) = ComRef::query(texture.0, &IID_GALA_PIXELS) else {
            // Another Direct3D 11's (DXVK's, which has its own dxgi).
            gap(b"IDXGIFactory2::CreateSwapChainForComposition(device)", 0);
            return Err(DXGI_ERROR_UNSUPPORTED);
        };
        out.push(Buffer { texture, pixels, differs: [0; 4] });
    }
    Ok(out)
}

/// IDXGIFactory2::CreateSwapChainForComposition.
pub fn for_composition(device: Obj, desc: *const Desc1, out: *mut Obj) -> HResult {
    put(out, null_mut());
    let Some(d) = read(desc).filter(|_| !device.is_null() && !out.is_null()) else {
        return DXGI_ERROR_INVALID_CALL;
    };
    // B8G8R8A8, R8G8B8A8; R16G16B16A16_FLOAT and R10G10B10A2 on Windows.
    let format = match d.format {
        87 | 28 => true,
        10 | 24 => {
            gap(b"IDXGIFactory2::CreateSwapChainForComposition(format)", d.format.into());
            return DXGI_ERROR_UNSUPPORTED;
        }
        _ => false,
    };
    let known = format
        && d.width != 0
        && d.height != 0
        && d.samples == 1
        && (2..=16).contains(&d.count)
        && d.scaling <= 1
        && FLIP.contains(&d.effect)
        && matches!(d.alpha, 0 | 1 | 3);
    if !known {
        return DXGI_ERROR_INVALID_CALL;
    }
    if d.flags != 0 || d.stereo != 0 {
        gap(b"IDXGIFactory2::CreateSwapChainForComposition(flags)", d.flags.into());
        return DXGI_ERROR_UNSUPPORTED;
    }
    const IID_D3D11_DEVICE: Guid =
        guid(0xdb6f_6ddb, 0xac77, 0x4e88, [0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40]);
    let Some(device) = ComRef::query(device, &IID_D3D11_DEVICE) else {
        gap(b"IDXGIFactory2::CreateSwapChainForComposition(device)", 1);
        return DXGI_ERROR_UNSUPPORTED;
    };
    let r = match buffers(&device, &d) {
        Ok(buffers) => give(
            out,
            SwapChain {
                hdr: Header::new(&CHAIN),
                face: (&FACE as *const VTable<5>).cast(),
                device,
                presents: AtomicU32::new(0),
                s: core::cell::UnsafeCell::new(State {
                    desc: d,
                    buffers,
                    presented: false,
                    shown: None,
                    with: 0,
                }),
            },
        ),
        Err(r) => r,
    };
    answered(b"IDXGIFactory2::CreateSwapChainForComposition", r)
}

extern "system" fn chain_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    if read(iid) == Some(IID_GALA_CHAIN) && !out.is_null() {
        add_ref(this);
        // SAFETY: gala's own face within the swap chain.
        put(out, unsafe { this.cast::<u8>().add(FACE_AT).cast() });
        return S_OK;
    }
    let known = [IID_IUNKNOWN, IID_OBJECT, IID_SUBOBJECT, IID_CHAIN, IID_CHAIN1];
    query(this, iid, out, &known, b"IDXGISwapChain1::QueryInterface")
}

extern "system" fn get_device(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    put(out, null_mut());
    let Some(id) = read(iid) else { return E_INVALIDARG };
    match ComRef::query(chain(this).device.0, &id) {
        Some(d) => {
            put(out, d.0);
            core::mem::forget(d);
            S_OK
        }
        None => E_NOINTERFACE,
    }
}

/// Copies `r` of buffer `from` into buffer `to`.
fn copy(from: &Bits, to: &Bits, r: Rect) {
    if is_empty(r) {
        return;
    }
    let n = (r[2] - r[0]) as usize * 4;
    for y in r[1] as usize..r[3] as usize {
        let at = y * from.pitch as usize + r[0] as usize * 4;
        // SAFETY: `r` lies in both (one size, one pitch, 4 bytes a pixel);
        // they are two buffers.
        unsafe { core::ptr::copy_nonoverlapping(from.at.add(at), to.at.add(at), n) };
    }
}

/// Outside its dirty rectangles a presented picture is the one before it:
/// `new` gets from `old` what may differ outside `dirty`.
fn complete(old: &Bits, new: &Bits, differs: Rect, dirty: &[Rect]) {
    let [left, top, right, bottom] = differs;
    let mut y = top;
    while y < bottom {
        // The rows down to where some rectangle begins or ends have the
        // same gaps between them.
        let edges = dirty.iter().flat_map(|r| [r[1], r[3]]);
        let below = edges.filter(|&e| e > y).fold(bottom, i32::min);
        let mut x = left;
        while x < right {
            let here = dirty.iter().filter(|r| r[1] <= y && y < r[3]);
            let covered = here.clone().find(|r| r[0] <= x && x < r[2]);
            if let Some(r) = covered {
                x = r[2];
                continue;
            }
            let next = here.map(|r| r[0]).filter(|&l| l > x).fold(right, i32::min);
            copy(old, new, [x, y, next, below]);
            x = next;
        }
        y = below;
    }
}

fn show(this: Obj, interval: u32, flags: u32, dirty: &[Rect]) -> HResult {
    let s = state(this);
    let all = [0, 0, s.desc.width as i32, s.desc.height as i32];
    if interval > 4 || dirty.iter().any(|&r| is_empty(r) || intersect(r, all) != r) {
        return DXGI_ERROR_INVALID_CALL;
    }
    if flags & PRESENT_TEST != 0 {
        return S_OK;
    }
    if flags != 0 {
        gap(b"IDXGISwapChain1::Present(flags)", flags.into());
    }
    let changed =
        if dirty.is_empty() { all } else { dirty.iter().fold([0; 4], |a, &r| around(a, r)) };
    let n = s.buffers.len();
    let (new, old) = (&s.buffers[0], &s.buffers[n - 1]);
    let differs = around(new.differs, Pixels::written(&new.pixels));
    if s.presented && !dirty.is_empty() {
        complete(&Pixels::bits(&old.pixels), &Pixels::bits(&new.pixels), differs, dirty);
    }
    // The others are now a picture further behind.
    for b in &mut s.buffers {
        b.differs = around(b.differs, changed);
    }
    s.buffers[0].differs = [0; 4];
    for i in 1..n {
        Pixels::exchange(&s.buffers[i - 1].pixels, &s.buffers[i].pixels);
        let (a, b) = s.buffers.split_at_mut(i);
        core::mem::swap(&mut a[i - 1].differs, &mut b[0].differs);
    }
    let first = !core::mem::replace(&mut s.presented, true);
    let (shown, with) = (s.shown, s.with);
    chain(this).presents.fetch_add(1, Ordering::Relaxed);
    if let Some(shown) = shown {
        shown(with, this, if first { &all } else { &changed });
    }
    S_OK
}

extern "system" fn present(this: Obj, interval: u32, flags: u32) -> HResult {
    show(this, interval, flags, &[])
}

extern "system" fn present1(this: Obj, interval: u32, flags: u32, p: *const Parameters) -> HResult {
    let Some(p) = read(p) else { return DXGI_ERROR_INVALID_CALL };
    if !p.scroll.is_null() || !p.offset.is_null() {
        gap(b"IDXGISwapChain1::Present1(scroll)", 0);
        return DXGI_ERROR_INVALID_CALL;
    }
    let dirty = if p.dirty == 0 || p.rects.is_null() {
        &[]
    } else {
        // SAFETY: the caller's array of `dirty` rectangles.
        unsafe { core::slice::from_raw_parts(p.rects, p.dirty as usize) }
    };
    show(this, interval, flags, dirty)
}

extern "system" fn get_buffer(this: Obj, i: u32, iid: *const Guid, out: *mut Obj) -> HResult {
    put(out, null_mut());
    let (Some(b), Some(id)) = (state(this).buffers.get(i as usize), read(iid)) else {
        return DXGI_ERROR_INVALID_CALL;
    };
    match ComRef::query(b.texture.0, &id) {
        Some(t) => {
            put(out, t.0);
            core::mem::forget(t);
            S_OK
        }
        None => E_NOINTERFACE,
    }
}

extern "system" fn resize(
    this: Obj,
    count: u32,
    width: u32,
    height: u32,
    format: u32,
    flags: u32,
) -> HResult {
    let s = state(this);
    let mut d = s.desc;
    // No window says what size 0 is.
    if width == 0 || height == 0 {
        return E_INVALIDARG;
    }
    (d.width, d.height) = (width, height);
    d.count = if count == 0 { d.count } else { count };
    d.format = if format == 0 { d.format } else { format };
    if !(2..=16).contains(&d.count) || !matches!(d.format, 87 | 28) || flags != s.desc.flags {
        return DXGI_ERROR_INVALID_CALL;
    }
    // Every buffer a program still holds keeps the old ones alive: two
    // references of ours each (the texture and gala's face of it).
    if s.buffers.iter().any(|b| b.texture.clone().count() > 3) {
        return DXGI_ERROR_INVALID_CALL;
    }
    match buffers(&chain(this).device, &d) {
        Ok(b) => {
            (s.buffers, s.desc, s.presented) = (b, d, false);
            S_OK
        }
        Err(r) => answered(b"IDXGISwapChain1::ResizeBuffers", r),
    }
}

extern "system" fn get_desc(this: Obj, out: *mut Desc) -> HResult {
    if out.is_null() {
        return DXGI_ERROR_INVALID_CALL;
    }
    let d = state(this).desc;
    put(
        out,
        Desc {
            width: d.width,
            height: d.height,
            refresh: [0, 1],
            format: d.format,
            scanline: 0,
            scaling: 0,
            samples: d.samples,
            quality: d.quality,
            usage: d.usage,
            count: d.count,
            window: 0,
            windowed: 1,
            effect: d.effect,
            flags: d.flags,
        },
    );
    S_OK
}

extern "system" fn get_desc1(this: Obj, out: *mut Desc1) -> HResult {
    if out.is_null() {
        return DXGI_ERROR_INVALID_CALL;
    }
    put(out, state(this).desc);
    S_OK
}

/// GetHwnd: there is no window.
extern "system" fn get_hwnd(_this: Obj, out: *mut usize) -> HResult {
    put(out, 0);
    DXGI_ERROR_INVALID_CALL
}

extern "system" fn set_fullscreen(_this: Obj, _on: i32, _output: Obj) -> HResult {
    DXGI_ERROR_INVALID_CALL
}

extern "system" fn get_fullscreen(_this: Obj, on: *mut i32, output: *mut Obj) -> HResult {
    put(on, 0);
    put(output, null_mut());
    S_OK
}

extern "system" fn output(_this: Obj, out: *mut Obj) -> HResult {
    put(out, null_mut());
    DXGI_ERROR_UNSUPPORTED
}

extern "system" fn last_present(this: Obj, out: *mut u32) -> HResult {
    put(out, chain(this).presents.load(Ordering::Relaxed));
    S_OK
}

mod rest {
    crate::unimplemented_methods! { "IDXGISwapChain1":
        SetPrivateData(a, b, c),
        SetPrivateDataInterface(a, b),
        GetPrivateData(a, b, c),
        GetParent(a, b),
        ResizeTarget(a),
        GetFrameStatistics(a),
        GetFullscreenDesc(a),
        GetCoreWindow(a, b),
        IsTemporaryMonoSupported(),
        GetRestrictToOutput(a),
        SetBackgroundColor(a),
        GetBackgroundColor(a),
        SetRotation(a),
        GetRotation(a),
    }
}

static CHAIN: VTable<29> = VTable([
    chain_query as *const (),
    add_ref as *const (),
    release::<SwapChain> as *const (),
    rest::SetPrivateData as *const (),
    rest::SetPrivateDataInterface as *const (),
    rest::GetPrivateData as *const (),
    rest::GetParent as *const (),
    get_device as *const (),
    present as *const (),
    get_buffer as *const (),
    set_fullscreen as *const (),
    get_fullscreen as *const (),
    get_desc as *const (),
    resize as *const (),
    rest::ResizeTarget as *const (),
    output as *const (),
    rest::GetFrameStatistics as *const (),
    last_present as *const (),
    get_desc1 as *const (),
    rest::GetFullscreenDesc as *const (),
    get_hwnd as *const (),
    rest::GetCoreWindow as *const (),
    present1 as *const (),
    rest::IsTemporaryMonoSupported as *const (),
    rest::GetRestrictToOutput as *const (),
    rest::SetBackgroundColor as *const (),
    rest::GetBackgroundColor as *const (),
    rest::SetRotation as *const (),
    rest::GetRotation as *const (),
]);

// ---- gala's face of a swap chain (com::Chain) ----

fn of_face(this: Obj) -> Obj {
    // SAFETY: the face lies FACE_AT bytes into its swap chain.
    unsafe { this.cast::<u8>().sub(FACE_AT).cast() }
}

extern "system" fn face_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    chain_query(of_face(this), iid, out)
}

extern "system" fn face_add_ref(this: Obj) -> u32 {
    add_ref(of_face(this))
}

extern "system" fn face_release(this: Obj) -> u32 {
    release::<SwapChain>(of_face(this))
}

extern "system" fn face_front(this: Obj, out: *mut Bits) -> HResult {
    let s = state(of_face(this));
    match s.buffers.last().filter(|_| s.presented) {
        Some(b) => {
            put(out, Bits { alpha: s.desc.alpha, ..Pixels::bits(&b.pixels) });
            S_OK
        }
        None => DXGI_ERROR_INVALID_CALL,
    }
}

extern "system" fn face_tell(this: Obj, shown: Option<Shown>, with: usize) {
    let s = state(of_face(this));
    (s.shown, s.with) = (shown, with);
}

static FACE: VTable<5> = VTable([
    face_query as *const (),
    face_add_ref as *const (),
    face_release as *const (),
    face_front as *const (),
    face_tell as *const (),
]);
