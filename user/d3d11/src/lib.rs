//! gala's d3d11.dll: Direct3D 11 in software, as far as its textures go
//! (ARCHITECTURE "Direct3D 11 in software"; ROADMAP GPU G2). A program
//! that asks for the software renderer (D3D_DRIVER_TYPE_WARP) gets a
//! device whose textures it can make, map, copy, fill and present; that
//! is what a program needs that draws by itself and shows its pictures
//! through DXGI and DirectComposition, as Chromium does without a GPU.
//! There is no shader and no pipeline: each method of those records
//! itself (`d3d11.dll!ID3D11DeviceContext::<method>`), and the device
//! says so in the one way Direct3D has, by its feature level, 9.1, the
//! lowest: a program that lists the levels it can use and leaves that one
//! out gets no device, as from a machine without a GPU. The other driver
//! types stay unsupported: gala has no adapter.
//!
//! DXVK's d3d11.dll, beside a program that ships it, is that program's
//! instead.
#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

extern crate alloc;

#[path = "../../com_common.rs"]
mod com;

use com::{
    Bits, ComRef, E_OUTOFMEMORY, Guid, HResult, Header, IID_GALA_PIXELS, IID_IUNKNOWN, Obj, Rect,
    S_OK, VTable, add_ref, answered, around, gap, give, guid, intersect, is_empty, put, query,
    read, release,
};
use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};
use gala_heap as _;

include!("../../gpu_common.rs");

const DLL: &[u8] = b"d3d11.dll";
/// S_FALSE: a device could be made (the caller asked for none).
const S_FALSE: i32 = 1;

const DRIVER_WARP: u32 = 5;
const SDK_VERSION: u32 = 7;
const LEVEL_9_1: u32 = 0x9100;

const IID_DEVICE: Guid =
    guid(0xdb6f_6ddb, 0xac77, 0x4e88, [0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40]);
const IID_CONTEXT: Guid =
    guid(0xc0bf_a96c, 0xe089, 0x44fb, [0x8e, 0xaf, 0x26, 0xf8, 0x79, 0x61, 0x90, 0xda]);
const IID_CHILD: Guid =
    guid(0x1841_e5c8, 0x16b0, 0x489b, [0xbc, 0xc8, 0x44, 0xcf, 0xb0, 0xd5, 0xde, 0xae]);
const IID_RESOURCE: Guid =
    guid(0xdc8e_63f3, 0xd12b, 0x4952, [0xb4, 0x7b, 0x5e, 0x45, 0x02, 0x6a, 0x86, 0x2d]);
const IID_TEXTURE2D: Guid =
    guid(0x6f15_aaf2, 0xd208, 0x4e89, [0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c]);
const IID_VIEW: Guid =
    guid(0x839d_1216, 0xbb2e, 0x412b, [0xb7, 0xf4, 0xa9, 0xdb, 0xeb, 0xe0, 0x8e, 0xd1]);
const IID_TARGET_VIEW: Guid =
    guid(0xdfdb_a067, 0x0b8d, 0x4865, [0x87, 0x5b, 0xd7, 0xb4, 0x51, 0x6c, 0xc1, 0x64]);

// ---- The device and its context ----------------------------------------------

/// A device and its immediate context: one object with two faces and one
/// count.
#[repr(C)]
struct Device {
    hdr: Header,
    context: *const (),
    flags: u32,
}

/// Where the context's face begins.
const CONTEXT_AT: usize = core::mem::offset_of!(Device, context);

fn device_of(this: Obj) -> &'static Device {
    // SAFETY: one of our devices, by its first face.
    unsafe { &*(this as *const Device) }
}

/// The device a context (this DLL's only kind) is a face of.
fn of_context(this: Obj) -> Obj {
    // SAFETY: the face lies CONTEXT_AT bytes into its device.
    unsafe { this.cast::<u8>().sub(CONTEXT_AT).cast() }
}

/// D3D11CreateDevice(pAdapter, DriverType, Software, Flags,
/// pFeatureLevels, FeatureLevels, SDKVersion, ppDevice, pFeatureLevel,
/// ppImmediateContext).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn D3D11CreateDevice(
    adapter: *mut c_void,
    driver: u32,
    _software: *mut c_void,
    flags: u32,
    levels: *const u32,
    count: u32,
    sdk: u32,
    device: *mut *mut c_void,
    level: *mut u32,
    context: *mut *mut c_void,
) -> i32 {
    clear(device);
    clear(context);
    put(level, 0);
    if sdk != SDK_VERSION || (driver == 0 && adapter.is_null()) {
        return E_INVALIDARG;
    }
    if driver != DRIVER_WARP || !adapter.is_null() {
        gap(b"D3D11CreateDevice", driver.into());
        return DXGI_ERROR_UNSUPPORTED;
    }
    // SAFETY: the caller's array of `count` levels.
    let wanted = |i: usize| unsafe { *levels.add(i) };
    if !levels.is_null() && !(0..count as usize).any(|i| wanted(i) == LEVEL_9_1) {
        gap(b"D3D11CreateDevice(WARP, level)", if count > 0 { wanted(0).into() } else { 0 });
        return DXGI_ERROR_UNSUPPORTED;
    }
    put(level, LEVEL_9_1);
    if device.is_null() && context.is_null() {
        return S_FALSE;
    }
    let mut made = null_mut();
    let face = (&CONTEXT as *const VTable<_>).cast();
    let r = give(&mut made, Device { hdr: Header::new(&DEVICE), context: face, flags });
    if r == S_OK {
        if !context.is_null() {
            immediate_context(made, context);
        }
        if device.is_null() {
            release::<Device>(made);
        } else {
            put(device, made);
        }
    }
    answered(b"D3D11CreateDevice(WARP)", r)
}

/// D3D11CreateDeviceAndSwapChain: a swap chain needs a window it draws
/// into, which this device has none of (dxgi's CreateSwapChainForHwnd).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn D3D11CreateDeviceAndSwapChain(
    _adapter: *mut c_void,
    _driver: u32,
    _software: *mut c_void,
    _flags: u32,
    _levels: *const u32,
    _count: u32,
    _sdk: u32,
    _desc: *const c_void,
    swap_chain: *mut *mut c_void,
    device: *mut *mut c_void,
    level: *mut u32,
    context: *mut *mut c_void,
) -> i32 {
    clear(swap_chain);
    clear(device);
    clear(context);
    put(level, 0);
    unsupported(b"d3d11.dll!D3D11CreateDeviceAndSwapChain");
    DXGI_ERROR_UNSUPPORTED
}

extern "system" fn device_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    query(this, iid, out, &[IID_IUNKNOWN, IID_DEVICE], b"ID3D11Device::QueryInterface")
}

extern "system" fn feature_level(_this: Obj) -> u32 {
    LEVEL_9_1
}

extern "system" fn creation_flags(this: Obj) -> u32 {
    device_of(this).flags
}

/// Nothing takes this device away.
extern "system" fn removed_reason(_this: Obj) -> HResult {
    S_OK
}

extern "system" fn immediate_context(this: Obj, out: *mut Obj) {
    add_ref(this);
    // SAFETY: the context's face within the device.
    put(out, unsafe { this.cast::<u8>().add(CONTEXT_AT).cast() });
}

extern "system" fn context_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    let known = [IID_IUNKNOWN, IID_CHILD, IID_CONTEXT];
    query(this, iid, out, &known, b"ID3D11DeviceContext::QueryInterface")
}

extern "system" fn context_add_ref(this: Obj) -> u32 {
    add_ref(of_context(this))
}

extern "system" fn context_release(this: Obj) -> u32 {
    release::<Device>(of_context(this))
}

extern "system" fn context_device(this: Obj, out: *mut Obj) {
    add_ref(of_context(this));
    put(out, of_context(this));
}

/// GetType (D3D11_DEVICE_CONTEXT_IMMEDIATE) and GetContextFlags: 0.
extern "system" fn context_type(_this: Obj) -> u32 {
    0
}

/// ClearState and Flush: nothing is bound, nothing waits.
extern "system" fn nothing_to_do(_this: Obj) {}

// ---- Textures ----------------------------------------------------------------

const USAGE_DEFAULT: u32 = 0;
const USAGE_IMMUTABLE: u32 = 1;
const USAGE_DYNAMIC: u32 = 2;
const USAGE_STAGING: u32 = 3;
const CPU_WRITE: u32 = 0x1_0000;
const CPU_READ: u32 = 0x2_0000;
const BIND_RENDER_TARGET: u32 = 0x20;
const MAX_SIDE: u32 = 16384;

/// D3D11_TEXTURE2D_DESC.
#[repr(C)]
#[derive(Clone, Copy)]
struct TextureDesc {
    width: u32,
    height: u32,
    mips: u32,
    array: u32,
    format: u32,
    samples: u32,
    quality: u32,
    usage: u32,
    bind: u32,
    cpu: u32,
    misc: u32,
}

/// D3D11_SUBRESOURCE_DATA, and D3D11_MAPPED_SUBRESOURCE.
#[repr(C)]
#[derive(Clone, Copy)]
struct Subresource {
    at: *mut c_void,
    row: u32,
    depth: u32,
}

/// D3D11_BOX.
#[repr(C)]
#[derive(Clone, Copy)]
struct Box3 {
    left: u32,
    top: u32,
    front: u32,
    right: u32,
    bottom: u32,
    back: u32,
}

#[repr(C)]
struct Texture {
    hdr: Header,
    /// gala's own face (`com::Pixels`).
    pixels: *const (),
    device: ComRef,
    desc: TextureDesc,
    /// Bytes a pixel.
    size: u32,
    /// The memory and the rectangle written since `Pixels::written`: a
    /// swap chain's buffers exchange theirs.
    held: Lock<Held>,
}

struct Held {
    at: *mut u8,
    written: Rect,
}

/// Held for as long as pixels are copied, by the threads of one device.
struct Lock<T> {
    taken: AtomicBool,
    v: core::cell::UnsafeCell<T>,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn SwitchToThread() -> i32;
}

impl<T> Lock<T> {
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        while self.taken.swap(true, Ordering::Acquire) {
            // SAFETY: a plain call.
            unsafe { SwitchToThread() };
        }
        // SAFETY: `taken` is ours until the store below.
        let r = f(unsafe { &mut *self.v.get() });
        self.taken.store(false, Ordering::Release);
        r
    }
}

const PIXELS_AT: usize = core::mem::offset_of!(Texture, pixels);

/// The bytes a pixel of the formats a texture may have (0: not one).
fn bytes_per_pixel(format: u32) -> u32 {
    match format {
        // R8G8B8A8, B8G8R8A8, B8G8R8X8 (each typeless, UNORM and sRGB),
        // R10G10B10A2, R32_FLOAT, R32_UINT.
        27..=29 | 87..=93 | 23..=25 | 41 | 42 => 4,
        // R16G16B16A16.
        9..=14 => 8,
        // R32G32B32A32.
        1..=4 => 16,
        // R8.
        60..=64 => 1,
        _ => 0,
    }
}

impl Texture {
    fn pitch(&self) -> u32 {
        (self.desc.width * self.size).next_multiple_of(16)
    }

    fn len(&self) -> usize {
        self.pitch() as usize * self.desc.height as usize
    }

    fn all(&self) -> Rect {
        [0, 0, self.desc.width as i32, self.desc.height as i32]
    }

    fn layout(len: usize) -> Option<core::alloc::Layout> {
        core::alloc::Layout::from_size_align(len, 16).ok()
    }

    /// Copies `r` of `from` (rows `pitch` bytes apart, `r`'s first pixel
    /// at its start) into this texture at `r`.
    fn write(&self, r: Rect, from: *const u8, pitch: usize) {
        let (n, own) = ((r[2] - r[0]) as usize * self.size as usize, self.pitch() as usize);
        self.held.with(|h| {
            for y in 0..(r[3] - r[1]) as usize {
                let to = (r[1] as usize + y) * own + r[0] as usize * self.size as usize;
                // SAFETY: `r` lies in this texture (the callers clip it);
                // the source has its rows.
                unsafe { core::ptr::copy(from.add(y * pitch), h.at.add(to), n) };
            }
            h.written = around(h.written, r);
        });
    }
}

impl Drop for Texture {
    fn drop(&mut self) {
        let len = self.len();
        self.held.with(|h| {
            if let Some(layout) = Texture::layout(len).filter(|_| !h.at.is_null()) {
                // SAFETY: allocated with this layout (an exchange is
                // between textures of one size).
                unsafe { alloc::alloc::dealloc(h.at, layout) };
            }
        });
    }
}

/// One of our textures, by its first face (the only resources there are).
fn texture_of(this: Obj) -> Option<&'static Texture> {
    // SAFETY: a resource of this DLL's device; the caller holds it.
    (!this.is_null()).then(|| unsafe { &*(this as *const Texture) })
}

fn of_pixels(this: Obj) -> Obj {
    // SAFETY: the face lies PIXELS_AT bytes into its texture.
    unsafe { this.cast::<u8>().sub(PIXELS_AT).cast() }
}

extern "system" fn create_texture2d(
    this: Obj,
    desc: *const TextureDesc,
    data: *const Subresource,
    out: *mut Obj,
) -> HResult {
    put(out, null_mut());
    let Some(d) = read(desc) else { return E_INVALIDARG };
    let cpu_ok = match d.usage {
        USAGE_DEFAULT => true,
        USAGE_IMMUTABLE => d.cpu == 0 && !data.is_null(),
        USAGE_DYNAMIC => d.cpu == CPU_WRITE && d.bind != 0,
        USAGE_STAGING => d.cpu != 0 && d.bind == 0,
        _ => false,
    };
    let known = d.cpu & !(CPU_READ | CPU_WRITE) == 0;
    if d.width == 0 || d.height == 0 || d.array == 0 || d.samples == 0 || !cpu_ok || !known {
        return E_INVALIDARG;
    }
    if d.width > MAX_SIDE || d.height > MAX_SIDE {
        return E_INVALIDARG;
    }
    let size = bytes_per_pixel(d.format);
    let single = d.mips == 1 || (d.width, d.height) == (1, 1);
    if size == 0 || !single || d.array != 1 || d.samples != 1 || d.misc != 0 {
        let detail = u64::from(d.format) << 32 | u64::from(d.misc & 0xffff) << 16;
        let detail = detail | u64::from(d.array.min(15) << 8 | d.samples.min(15) << 4);
        gap(b"ID3D11Device::CreateTexture2D(format, misc, array, samples, mips)", detail);
        return E_INVALIDARG;
    }
    if out.is_null() {
        return S_FALSE;
    }
    let none = Held { at: null_mut(), written: [0; 4] };
    let t = Texture {
        hdr: Header::new(&TEXTURE),
        pixels: (&PIXELS as *const VTable<6>).cast(),
        device: ComRef::new(this),
        desc: d,
        size,
        held: Lock { taken: AtomicBool::new(false), v: core::cell::UnsafeCell::new(none) },
    };
    let Some(layout) = Texture::layout(t.len()) else { return E_OUTOFMEMORY };
    // SAFETY: neither side is 0. A new texture is black and transparent.
    let at = unsafe { alloc::alloc::alloc_zeroed(layout) };
    if at.is_null() {
        gap(b"ID3D11Device::CreateTexture2D(out of memory)", t.len() as u64);
        return E_OUTOFMEMORY;
    }
    t.held.with(|h| h.at = at);
    if let Some(s) = read(data) {
        if s.at.is_null() {
            return E_INVALIDARG;
        }
        t.write(t.all(), s.at.cast(), s.row as usize);
    }
    give(out, t)
}

extern "system" fn texture_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    if read(iid) == Some(IID_GALA_PIXELS) && !out.is_null() {
        add_ref(this);
        // SAFETY: gala's own face within the texture.
        put(out, unsafe { this.cast::<u8>().add(PIXELS_AT).cast() });
        return S_OK;
    }
    let known = [IID_IUNKNOWN, IID_CHILD, IID_RESOURCE, IID_TEXTURE2D];
    query(this, iid, out, &known, b"ID3D11Texture2D::QueryInterface")
}

extern "system" fn child_device(this: Obj, out: *mut Obj) {
    put(out, null_mut());
    if let Some(t) = texture_of(this) {
        add_ref(t.device.0);
        put(out, t.device.0);
    }
}

/// D3D11_RESOURCE_DIMENSION_TEXTURE2D.
extern "system" fn dimension(_this: Obj, out: *mut u32) {
    put(out, 3);
}

/// An eviction priority says what to keep in a GPU's memory first.
extern "system" fn set_priority(_this: Obj, _priority: u32) {}

/// DXGI_RESOURCE_PRIORITY_NORMAL.
extern "system" fn priority(_this: Obj) -> u32 {
    0x7800_0000
}

extern "system" fn texture_desc(this: Obj, out: *mut TextureDesc) {
    if let Some(t) = texture_of(this) {
        put(out, t.desc);
    }
}

mod child {
    crate::unimplemented_methods! { "ID3D11DeviceChild":
        GetPrivateData(a, b, c),
        SetPrivateData(a, b, c),
        SetPrivateDataInterface(a, b),
    }
}

static TEXTURE: VTable<11> = VTable([
    texture_query as *const (),
    add_ref as *const (),
    release::<Texture> as *const (),
    child_device as *const (),
    child::GetPrivateData as *const (),
    child::SetPrivateData as *const (),
    child::SetPrivateDataInterface as *const (),
    dimension as *const (),
    set_priority as *const (),
    priority as *const (),
    texture_desc as *const (),
]);

// ---- gala's face of a texture (com::Pixels) ----

extern "system" fn pixels_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    texture_query(of_pixels(this), iid, out)
}

extern "system" fn pixels_add_ref(this: Obj) -> u32 {
    add_ref(of_pixels(this))
}

extern "system" fn pixels_release(this: Obj) -> u32 {
    release::<Texture>(of_pixels(this))
}

extern "system" fn pixels_bits(this: Obj, out: *mut Bits) {
    if let Some(t) = texture_of(of_pixels(this)) {
        let (width, height, format) = (t.desc.width, t.desc.height, t.desc.format);
        let at = t.held.with(|h| h.at);
        put(out, Bits { at, pitch: t.pitch(), width, height, format, alpha: 0 });
    }
}

extern "system" fn pixels_exchange(this: Obj, other: Obj) {
    if let (Some(a), Some(b)) = (texture_of(of_pixels(this)), texture_of(of_pixels(other)))
        && !core::ptr::eq(a, b)
        && a.len() == b.len()
    {
        a.held.with(|x| b.held.with(|y| core::mem::swap(x, y)));
    }
}

extern "system" fn pixels_written(this: Obj, out: *mut Rect) {
    if let Some(t) = texture_of(of_pixels(this)) {
        put(out, t.held.with(|h| core::mem::take(&mut h.written)));
    }
}

static PIXELS: VTable<6> = VTable([
    pixels_query as *const (),
    pixels_add_ref as *const (),
    pixels_release as *const (),
    pixels_bits as *const (),
    pixels_exchange as *const (),
    pixels_written as *const (),
]);

// ---- What the context does with textures ----

/// D3D11_MAP: READ 1, WRITE 2, READ_WRITE 3, WRITE_DISCARD 4,
/// WRITE_NO_OVERWRITE 5. The memory is the texture's own, so what is
/// written through a mapping is there at once, and nothing waits (`flags`
/// may ask not to).
extern "system" fn map(
    _this: Obj,
    resource: Obj,
    sub: u32,
    kind: u32,
    _flags: u32,
    out: *mut Subresource,
) -> HResult {
    put(out, Subresource { at: null_mut(), row: 0, depth: 0 });
    let Some(t) = texture_of(resource) else { return E_INVALIDARG };
    let allowed = match kind {
        1 => t.desc.cpu & CPU_READ != 0,
        2 => t.desc.cpu & CPU_WRITE != 0 && t.desc.usage == USAGE_STAGING,
        3 => t.desc.cpu & CPU_READ != 0 && t.desc.cpu & CPU_WRITE != 0,
        4 | 5 => t.desc.usage == USAGE_DYNAMIC,
        _ => false,
    };
    if sub != 0 || !allowed || t.desc.usage == USAGE_DEFAULT || out.is_null() {
        return E_INVALIDARG;
    }
    let at = t.held.with(|h| {
        if kind != 1 {
            h.written = t.all();
        }
        h.at
    });
    put(out, Subresource { at: at.cast(), row: t.pitch(), depth: t.len() as u32 });
    S_OK
}

extern "system" fn unmap(_this: Obj, _resource: Obj, _sub: u32) {}

/// The part of `t` that `b` names (None: all of it); Windows takes the
/// device away from a program whose box leaves the texture.
fn boxed(t: &Texture, b: Option<Box3>) -> Rect {
    let Some(b) = b else { return t.all() };
    if b.front >= b.back {
        return [0; 4];
    }
    let at = |v: u32| v.min(MAX_SIDE) as i32;
    intersect(t.all(), [at(b.left), at(b.top), at(b.right), at(b.bottom)])
}

#[allow(clippy::too_many_arguments)]
extern "system" fn copy_region(
    _this: Obj,
    to: Obj,
    to_sub: u32,
    x: u32,
    y: u32,
    _z: u32,
    from: Obj,
    from_sub: u32,
    part: *const Box3,
) {
    let (Some(d), Some(s)) = (texture_of(to), texture_of(from)) else { return };
    if to_sub != 0 || from_sub != 0 || d.size != s.size || d.desc.usage == USAGE_IMMUTABLE {
        gap(b"ID3D11DeviceContext::CopySubresourceRegion(resources)", d.desc.format.into());
        return;
    }
    let r = boxed(s, read(part));
    if is_empty(r) {
        return;
    }
    let (x, y) = (x.min(MAX_SIDE) as i32, y.min(MAX_SIDE) as i32);
    let whole = [x, y, x + r[2] - r[0], y + r[3] - r[1]];
    let target = intersect(whole, d.all());
    if target != whole {
        gap(b"ID3D11DeviceContext::CopySubresourceRegion(outside)", 0);
    }
    if !is_empty(target) {
        let from = s.held.with(|h| h.at);
        let at = r[1] as usize * s.pitch() as usize + r[0] as usize * s.size as usize;
        // SAFETY: the source's part `r` lies in it.
        d.write(target, unsafe { from.add(at) }, s.pitch() as usize);
    }
}

extern "system" fn copy_resource(this: Obj, to: Obj, from: Obj) {
    copy_region(this, to, 0, 0, 0, 0, from, 0, core::ptr::null());
}

extern "system" fn update(
    _this: Obj,
    to: Obj,
    sub: u32,
    part: *const Box3,
    from: *const u8,
    row: u32,
    _depth: u32,
) {
    let Some(t) = texture_of(to) else { return };
    let r = boxed(t, read(part));
    if sub != 0 || t.desc.usage != USAGE_DEFAULT || from.is_null() {
        gap(b"ID3D11DeviceContext::UpdateSubresource(resource)", t.desc.usage.into());
    } else if !is_empty(r) {
        t.write(r, from, row as usize);
    }
}

// ---- Render target views ----

#[repr(C)]
struct View {
    hdr: Header,
    device: ComRef,
    texture: ComRef,
}

fn view_of(this: Obj) -> &'static View {
    // SAFETY: a view of this DLL's device; the caller holds it.
    unsafe { &*(this as *const View) }
}

/// A view of the whole texture in its own format (the only kind).
extern "system" fn create_view(
    this: Obj,
    resource: Obj,
    desc: *const u32,
    out: *mut Obj,
) -> HResult {
    put(out, null_mut());
    let Some(t) = texture_of(resource) else { return E_INVALIDARG };
    if t.desc.bind & BIND_RENDER_TARGET == 0 {
        return E_INVALIDARG;
    }
    if let Some(format) = read(desc)
        && format != 0
        && format != t.desc.format
    {
        gap(b"ID3D11Device::CreateRenderTargetView(format)", format.into());
        return E_INVALIDARG;
    }
    let view =
        View { hdr: Header::new(&VIEW), device: ComRef::new(this), texture: ComRef::new(resource) };
    give(out, view)
}

extern "system" fn view_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    let known = [IID_IUNKNOWN, IID_CHILD, IID_VIEW, IID_TARGET_VIEW];
    query(this, iid, out, &known, b"ID3D11RenderTargetView::QueryInterface")
}

extern "system" fn view_device(this: Obj, out: *mut Obj) {
    add_ref(view_of(this).device.0);
    put(out, view_of(this).device.0);
}

extern "system" fn view_resource(this: Obj, out: *mut Obj) {
    add_ref(view_of(this).texture.0);
    put(out, view_of(this).texture.0);
}

mod view {
    crate::unimplemented_methods! { "ID3D11RenderTargetView": GetDesc(a) }
}

static VIEW: VTable<9> = VTable([
    view_query as *const (),
    add_ref as *const (),
    release::<View> as *const (),
    view_device as *const (),
    child::GetPrivateData as *const (),
    child::SetPrivateData as *const (),
    child::SetPrivateDataInterface as *const (),
    view_resource as *const (),
    view::GetDesc as *const (),
]);

extern "system" fn clear_view(_this: Obj, view: Obj, colour: *const [f32; 4]) {
    if view.is_null() {
        return;
    }
    let (Some(t), Some(c)) = (texture_of(view_of(view).texture.0), read(colour)) else { return };
    let byte = |v: f32| (v.clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
    let (r, g, b, a) = (byte(c[0]), byte(c[1]), byte(c[2]), byte(c[3]));
    let pixel = match t.desc.format {
        87 | 88 => [b, g, r, a],
        28 => [r, g, b, a],
        other => {
            gap(b"ID3D11DeviceContext::ClearRenderTargetView(format)", other.into());
            return;
        }
    };
    t.held.with(|h| {
        for y in 0..t.desc.height as usize {
            // SAFETY: a row of the texture, `width` pixels of 4 bytes.
            let row = unsafe { h.at.add(y * t.pitch() as usize).cast::<[u8; 4]>() };
            for x in 0..t.desc.width as usize {
                // SAFETY: as above.
                unsafe { row.add(x).write(pixel) };
            }
        }
        h.written = t.all();
    });
}

// Not implemented, each a ledger row when called.
mod device {
    crate::unimplemented_methods! { "ID3D11Device":
        CreateBuffer(a, b, c),
        CreateTexture1D(a, b, c),
        CreateTexture3D(a, b, c),
        CreateShaderResourceView(a, b, c),
        CreateUnorderedAccessView(a, b, c),
        CreateDepthStencilView(a, b, c),
        CreateInputLayout(a, b, c, d, e),
        CreateVertexShader(a, b, c, d),
        CreateGeometryShader(a, b, c, d),
        CreateGeometryShaderWithStreamOutput(a, b, c, d, e, f, g, h, i),
        CreatePixelShader(a, b, c, d),
        CreateHullShader(a, b, c, d),
        CreateDomainShader(a, b, c, d),
        CreateComputeShader(a, b, c, d),
        CreateClassLinkage(a),
        CreateBlendState(a, b),
        CreateDepthStencilState(a, b),
        CreateRasterizerState(a, b),
        CreateSamplerState(a, b),
        CreateQuery(a, b),
        CreatePredicate(a, b),
        CreateCounter(a, b),
        CreateDeferredContext(a, b),
        OpenSharedResource(a, b, c),
        CheckFormatSupport(a, b),
        CheckMultisampleQualityLevels(a, b, c),
        CheckCounterInfo(a),
        CheckCounter(a, b, c, d, e, f, g, h, i),
        CheckFeatureSupport(a, b, c),
        GetPrivateData(a, b, c),
        SetPrivateData(a, b, c),
        SetPrivateDataInterface(a, b),
        SetExceptionMode(a),
        GetExceptionMode(),
    }
}

static DEVICE: VTable<43> = VTable([
    device_query as *const (),
    add_ref as *const (),
    release::<Device> as *const (),
    device::CreateBuffer as *const (),
    device::CreateTexture1D as *const (),
    create_texture2d as *const (),
    device::CreateTexture3D as *const (),
    device::CreateShaderResourceView as *const (),
    device::CreateUnorderedAccessView as *const (),
    create_view as *const (),
    device::CreateDepthStencilView as *const (),
    device::CreateInputLayout as *const (),
    device::CreateVertexShader as *const (),
    device::CreateGeometryShader as *const (),
    device::CreateGeometryShaderWithStreamOutput as *const (),
    device::CreatePixelShader as *const (),
    device::CreateHullShader as *const (),
    device::CreateDomainShader as *const (),
    device::CreateComputeShader as *const (),
    device::CreateClassLinkage as *const (),
    device::CreateBlendState as *const (),
    device::CreateDepthStencilState as *const (),
    device::CreateRasterizerState as *const (),
    device::CreateSamplerState as *const (),
    device::CreateQuery as *const (),
    device::CreatePredicate as *const (),
    device::CreateCounter as *const (),
    device::CreateDeferredContext as *const (),
    device::OpenSharedResource as *const (),
    device::CheckFormatSupport as *const (),
    device::CheckMultisampleQualityLevels as *const (),
    device::CheckCounterInfo as *const (),
    device::CheckCounter as *const (),
    device::CheckFeatureSupport as *const (),
    device::GetPrivateData as *const (),
    device::SetPrivateData as *const (),
    device::SetPrivateDataInterface as *const (),
    feature_level as *const (),
    creation_flags as *const (),
    removed_reason as *const (),
    immediate_context as *const (),
    device::SetExceptionMode as *const (),
    device::GetExceptionMode as *const (),
]);

// Not implemented, each a ledger row when called.
mod context {
    crate::unimplemented_methods! { "ID3D11DeviceContext":
        GetPrivateData(a, b, c),
        SetPrivateData(a, b, c),
        SetPrivateDataInterface(a, b),
        VSSetConstantBuffers(a, b, c),
        PSSetShaderResources(a, b, c),
        PSSetShader(a, b, c),
        PSSetSamplers(a, b, c),
        VSSetShader(a, b, c),
        DrawIndexed(a, b, c),
        Draw(a, b),
        PSSetConstantBuffers(a, b, c),
        IASetInputLayout(a),
        IASetVertexBuffers(a, b, c, d, e),
        IASetIndexBuffer(a, b, c),
        DrawIndexedInstanced(a, b, c, d, e),
        DrawInstanced(a, b, c, d),
        GSSetConstantBuffers(a, b, c),
        GSSetShader(a, b, c),
        IASetPrimitiveTopology(a),
        VSSetShaderResources(a, b, c),
        VSSetSamplers(a, b, c),
        Begin(a),
        End(a),
        GetData(a, b, c, d),
        SetPredication(a, b),
        GSSetShaderResources(a, b, c),
        GSSetSamplers(a, b, c),
        OMSetRenderTargets(a, b, c),
        OMSetRenderTargetsAndUnorderedAccessViews(a, b, c, d, e, f, g),
        OMSetBlendState(a, b, c),
        OMSetDepthStencilState(a, b),
        SOSetTargets(a, b, c),
        DrawAuto(),
        DrawIndexedInstancedIndirect(a, b),
        DrawInstancedIndirect(a, b),
        Dispatch(a, b, c),
        DispatchIndirect(a, b),
        RSSetState(a),
        RSSetViewports(a, b),
        RSSetScissorRects(a, b),
        CopyStructureCount(a, b, c),
        ClearUnorderedAccessViewUint(a, b),
        ClearUnorderedAccessViewFloat(a, b),
        ClearDepthStencilView(a, b, c, d),
        GenerateMips(a),
        SetResourceMinLOD(a, b),
        GetResourceMinLOD(a),
        ResolveSubresource(a, b, c, d, e),
        ExecuteCommandList(a, b),
        HSSetShaderResources(a, b, c),
        HSSetShader(a, b, c),
        HSSetSamplers(a, b, c),
        HSSetConstantBuffers(a, b, c),
        DSSetShaderResources(a, b, c),
        DSSetShader(a, b, c),
        DSSetSamplers(a, b, c),
        DSSetConstantBuffers(a, b, c),
        CSSetShaderResources(a, b, c),
        CSSetUnorderedAccessViews(a, b, c, d),
        CSSetShader(a, b, c),
        CSSetSamplers(a, b, c),
        CSSetConstantBuffers(a, b, c),
        VSGetConstantBuffers(a, b, c),
        PSGetShaderResources(a, b, c),
        PSGetShader(a, b, c),
        PSGetSamplers(a, b, c),
        VSGetShader(a, b, c),
        PSGetConstantBuffers(a, b, c),
        IAGetInputLayout(a),
        IAGetVertexBuffers(a, b, c, d, e),
        IAGetIndexBuffer(a, b, c),
        GSGetConstantBuffers(a, b, c),
        GSGetShader(a, b, c),
        IAGetPrimitiveTopology(a),
        VSGetShaderResources(a, b, c),
        VSGetSamplers(a, b, c),
        GetPredication(a, b),
        GSGetShaderResources(a, b, c),
        GSGetSamplers(a, b, c),
        OMGetRenderTargets(a, b, c),
        OMGetRenderTargetsAndUnorderedAccessViews(a, b, c, d, e, f),
        OMGetBlendState(a, b, c),
        OMGetDepthStencilState(a, b),
        SOGetTargets(a, b),
        RSGetState(a),
        RSGetViewports(a, b),
        RSGetScissorRects(a, b),
        HSGetShaderResources(a, b, c),
        HSGetShader(a, b, c),
        HSGetSamplers(a, b, c),
        HSGetConstantBuffers(a, b, c),
        DSGetShaderResources(a, b, c),
        DSGetShader(a, b, c),
        DSGetSamplers(a, b, c),
        DSGetConstantBuffers(a, b, c),
        CSGetShaderResources(a, b, c),
        CSGetUnorderedAccessViews(a, b, c),
        CSGetShader(a, b, c),
        CSGetSamplers(a, b, c),
        CSGetConstantBuffers(a, b, c),
        FinishCommandList(a, b),
    }
}

static CONTEXT: VTable<115> = VTable([
    context_query as *const (),
    context_add_ref as *const (),
    context_release as *const (),
    context_device as *const (),
    context::GetPrivateData as *const (),
    context::SetPrivateData as *const (),
    context::SetPrivateDataInterface as *const (),
    context::VSSetConstantBuffers as *const (),
    context::PSSetShaderResources as *const (),
    context::PSSetShader as *const (),
    context::PSSetSamplers as *const (),
    context::VSSetShader as *const (),
    context::DrawIndexed as *const (),
    context::Draw as *const (),
    map as *const (),
    unmap as *const (),
    context::PSSetConstantBuffers as *const (),
    context::IASetInputLayout as *const (),
    context::IASetVertexBuffers as *const (),
    context::IASetIndexBuffer as *const (),
    context::DrawIndexedInstanced as *const (),
    context::DrawInstanced as *const (),
    context::GSSetConstantBuffers as *const (),
    context::GSSetShader as *const (),
    context::IASetPrimitiveTopology as *const (),
    context::VSSetShaderResources as *const (),
    context::VSSetSamplers as *const (),
    context::Begin as *const (),
    context::End as *const (),
    context::GetData as *const (),
    context::SetPredication as *const (),
    context::GSSetShaderResources as *const (),
    context::GSSetSamplers as *const (),
    context::OMSetRenderTargets as *const (),
    context::OMSetRenderTargetsAndUnorderedAccessViews as *const (),
    context::OMSetBlendState as *const (),
    context::OMSetDepthStencilState as *const (),
    context::SOSetTargets as *const (),
    context::DrawAuto as *const (),
    context::DrawIndexedInstancedIndirect as *const (),
    context::DrawInstancedIndirect as *const (),
    context::Dispatch as *const (),
    context::DispatchIndirect as *const (),
    context::RSSetState as *const (),
    context::RSSetViewports as *const (),
    context::RSSetScissorRects as *const (),
    copy_region as *const (),
    copy_resource as *const (),
    update as *const (),
    context::CopyStructureCount as *const (),
    clear_view as *const (),
    context::ClearUnorderedAccessViewUint as *const (),
    context::ClearUnorderedAccessViewFloat as *const (),
    context::ClearDepthStencilView as *const (),
    context::GenerateMips as *const (),
    context::SetResourceMinLOD as *const (),
    context::GetResourceMinLOD as *const (),
    context::ResolveSubresource as *const (),
    context::ExecuteCommandList as *const (),
    context::HSSetShaderResources as *const (),
    context::HSSetShader as *const (),
    context::HSSetSamplers as *const (),
    context::HSSetConstantBuffers as *const (),
    context::DSSetShaderResources as *const (),
    context::DSSetShader as *const (),
    context::DSSetSamplers as *const (),
    context::DSSetConstantBuffers as *const (),
    context::CSSetShaderResources as *const (),
    context::CSSetUnorderedAccessViews as *const (),
    context::CSSetShader as *const (),
    context::CSSetSamplers as *const (),
    context::CSSetConstantBuffers as *const (),
    context::VSGetConstantBuffers as *const (),
    context::PSGetShaderResources as *const (),
    context::PSGetShader as *const (),
    context::PSGetSamplers as *const (),
    context::VSGetShader as *const (),
    context::PSGetConstantBuffers as *const (),
    context::IAGetInputLayout as *const (),
    context::IAGetVertexBuffers as *const (),
    context::IAGetIndexBuffer as *const (),
    context::GSGetConstantBuffers as *const (),
    context::GSGetShader as *const (),
    context::IAGetPrimitiveTopology as *const (),
    context::VSGetShaderResources as *const (),
    context::VSGetSamplers as *const (),
    context::GetPredication as *const (),
    context::GSGetShaderResources as *const (),
    context::GSGetSamplers as *const (),
    context::OMGetRenderTargets as *const (),
    context::OMGetRenderTargetsAndUnorderedAccessViews as *const (),
    context::OMGetBlendState as *const (),
    context::OMGetDepthStencilState as *const (),
    context::SOGetTargets as *const (),
    context::RSGetState as *const (),
    context::RSGetViewports as *const (),
    context::RSGetScissorRects as *const (),
    context::HSGetShaderResources as *const (),
    context::HSGetShader as *const (),
    context::HSGetSamplers as *const (),
    context::HSGetConstantBuffers as *const (),
    context::DSGetShaderResources as *const (),
    context::DSGetShader as *const (),
    context::DSGetSamplers as *const (),
    context::DSGetConstantBuffers as *const (),
    context::CSGetShaderResources as *const (),
    context::CSGetUnorderedAccessViews as *const (),
    context::CSGetShader as *const (),
    context::CSGetSamplers as *const (),
    context::CSGetConstantBuffers as *const (),
    nothing_to_do as *const (),
    nothing_to_do as *const (),
    context_type as *const (),
    context_type as *const (),
    context::FinishCommandList as *const (),
]);
