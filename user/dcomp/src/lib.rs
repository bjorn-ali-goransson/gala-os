//! gala's dcomp.dll: DirectComposition as far as showing swap chains in
//! windows (ARCHITECTURE "DirectComposition"). A target is a window and a
//! tree of visuals, each at an offset with a swap chain's picture as its
//! content; Commit takes the tree as it is then, and from then on every
//! picture a swap chain of it presents goes into the window: the target
//! puts its visuals together here and hands the part that changed to the
//! kernel, which keeps it over (or under) what is painted there
//! (GalaWindowCompose).
//!
//! Only `DCompositionCreateDevice` gives a device. Surfaces to draw into,
//! transforms, clips, effects and animations are in the ledger when a
//! program calls for them.
#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

extern crate alloc;

#[path = "../../com_common.rs"]
mod com;

use alloc::vec::Vec;
use com::{
    Bits, Chain, ComRef, Guid, HResult, Header, IID_GALA_CHAIN, IID_IUNKNOWN, Obj, Rect, S_OK,
    VTable, add_ref, answered, gap, give, guid, intersect, is_empty, put, query, read, release,
};
use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};
use gala_heap as _;

include!("../../gpu_common.rs");

const DLL: &[u8] = b"dcomp.dll";
const E_ACCESSDENIED: i32 = 0x8007_0005_u32 as i32;
/// DCOMPOSITION_ERROR_WINDOW_ALREADY_COMPOSED.
const ALREADY_COMPOSED: i32 = 0x8898_0800_u32 as i32;

const IID_DEVICE: Guid =
    guid(0xc37e_a93a, 0xe7aa, 0x450d, [0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3]);
const IID_TARGET: Guid =
    guid(0xeacd_d04c, 0x117e, 0x4e17, [0x88, 0xf4, 0xd1, 0xb1, 0x2b, 0x0e, 0x3d, 0x89]);
const IID_VISUAL: Guid =
    guid(0x4d93_059d, 0x097b, 0x4651, [0x9a, 0x60, 0xf0, 0xf2, 0x51, 0x16, 0xe2, 0xf3]);

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn GalaWindowCompose(hwnd: u64, request: *const u32, pixels: *const u8, stride: usize) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn SwitchToThread() -> i32;
    fn GetCurrentProcessId() -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "user32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "user32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetWindowThreadProcessId(hwnd: usize, pid: *mut u32) -> u32;
    fn GetDesktopWindow() -> usize;
}

// ---- What a process composes ---------------------------------------------------

/// A swap chain in a committed tree and where it is.
struct Item {
    chain: ComRef,
    /// The swap chain as `Chain::tell` names it.
    named: Obj,
    x: i32,
    y: i32,
}

/// A target of this process, by its object.
struct Entry {
    target: Obj,
    device: Obj,
    hwnd: usize,
    topmost: bool,
    root: Option<ComRef>,
    /// What the last Commit took of the tree, bottom first.
    items: Vec<Item>,
    /// The size of the picture the kernel has (0 x 0: none).
    size: (i32, i32),
}

/// Every target and, under the same lock, every visual: a Present on one
/// thread draws what a Commit on another took.
struct Targets {
    taken: AtomicBool,
    all: core::cell::UnsafeCell<Vec<Entry>>,
}
// SAFETY: reached only through `with`.
unsafe impl Sync for Targets {}

static TARGETS: Targets =
    Targets { taken: AtomicBool::new(false), all: core::cell::UnsafeCell::new(Vec::new()) };

fn with<R>(f: impl FnOnce(&mut Vec<Entry>) -> R) -> R {
    while TARGETS.taken.swap(true, Ordering::Acquire) {
        // SAFETY: a plain call.
        unsafe { SwitchToThread() };
    }
    // SAFETY: `taken` is ours until the store below.
    let r = f(unsafe { &mut *TARGETS.all.get() });
    TARGETS.taken.store(false, Ordering::Release);
    r
}

/// A pixel of `b` as premultiplied B8G8R8A8.
fn pixel(b: &Bits, x: usize, y: usize) -> u32 {
    // SAFETY: inside the picture (the callers clip), 4 bytes a pixel.
    let v = unsafe { b.at.add(y * b.pitch as usize + 4 * x).cast::<u32>().read_unaligned() };
    let v = if b.format == 28 {
        (v & 0xff00_ff00) | ((v & 0xff) << 16) | ((v >> 16) & 0xff)
    } else {
        v
    };
    // DXGI_ALPHA_MODE_PREMULTIPLIED is 1; the others here are opaque.
    if b.alpha == 1 { v } else { v | 0xff00_0000 }
}

fn over(src: u32, dst: u32) -> u32 {
    let keep = 255 - (src >> 24);
    if keep == 0 {
        return src;
    }
    let mut out = 0;
    for shift in [0, 8, 16, 24] {
        let c = ((src >> shift) & 0xff) + (((dst >> shift) & 0xff) * keep + 127) / 255;
        out |= c.min(255) << shift;
    }
    out
}

/// Hands `part` (None: all) of what the target shows to the kernel.
fn compose(e: &mut Entry, part: Option<Rect>) {
    let mut shown: Vec<(Bits, i32, i32)> = Vec::new();
    let mut size = (0, 0);
    for i in &e.items {
        let Some(b) = Chain::front(&i.chain) else { continue };
        if shown.try_reserve(1).is_err() {
            return;
        }
        size = (size.0.max(i.x + b.width as i32), size.1.max(i.y + b.height as i32));
        shown.push((b, i.x, i.y));
    }
    let level = u32::from(e.topmost);
    if size.0 <= 0 || size.1 <= 0 {
        // Nothing presented yet leaves what was there; nothing in the
        // tree takes it away.
        if e.items.is_empty() && e.size != (0, 0) {
            let gone = [40, level | 2, 0, 0, 0, 0, 0, 0, 0, 0];
            // SAFETY: our request.
            unsafe { GalaWindowCompose(e.hwnd as u64, gone.as_ptr(), core::ptr::null(), 0) };
            e.size = (0, 0);
        }
        return;
    }
    let all = [0, 0, size.0, size.1];
    let r = match part {
        Some(r) if size == e.size => intersect(r, all),
        _ => all,
    };
    if is_empty(r) {
        return;
    }
    let (w, h) = ((r[2] - r[0]) as usize, (r[3] - r[1]) as usize);
    let place = [r[0], r[1], w as i32, h as i32].map(|v| v as u32);
    let request =
        [40, level, size.0 as u32, size.1 as u32, place[0], place[1], place[2], place[3], 0, 0];
    let status = match &shown[..] {
        // One picture as the kernel takes it: straight from its memory.
        [(b, 0, 0)] if b.format == 87 && b.alpha == 1 => {
            let at = r[1] as usize * b.pitch as usize + 4 * r[0] as usize;
            // SAFETY: the part lies in the picture.
            unsafe {
                GalaWindowCompose(e.hwnd as u64, request.as_ptr(), b.at.add(at), b.pitch as usize)
            }
        }
        _ => {
            let mut out: Vec<u32> = Vec::new();
            if out.try_reserve_exact(w * h).is_err() {
                gap(b"IDCompositionDevice::Commit(out of memory)", (w * h) as u64);
                return;
            }
            out.resize(w * h, 0);
            for (b, x, y) in &shown {
                let own = intersect(r, [*x, *y, x + b.width as i32, y + b.height as i32]);
                for py in own[1]..own[3] {
                    for px in own[0]..own[2] {
                        let to = (py - r[1]) as usize * w + (px - r[0]) as usize;
                        out[to] = over(pixel(b, (px - x) as usize, (py - y) as usize), out[to]);
                    }
                }
            }
            // SAFETY: our request and pixels.
            unsafe {
                GalaWindowCompose(e.hwnd as u64, request.as_ptr(), out.as_ptr().cast(), 4 * w)
            }
        }
    };
    if status == 0 {
        e.size = size;
    } else {
        // The window is gone, or the kernel has no memory for it.
        e.size = (0, 0);
        gap(b"IDCompositionDevice::Commit(window)", status.into());
    }
}

/// A swap chain of a committed tree has a new picture.
extern "system" fn shown(_with: usize, chain: Obj, part: *const Rect) {
    let Some(part) = read(part) else { return };
    with(|all| {
        for e in all.iter_mut() {
            let places = e.items.iter().filter(|i| i.named == chain);
            let part = places.fold([0; 4], |a, i| {
                let moved = [part[0] + i.x, part[1] + i.y, part[2] + i.x, part[3] + i.y];
                com::around(a, moved)
            });
            if !is_empty(part) {
                compose(e, Some(part));
            }
        }
    });
}

/// The swap chains under `visual`, bottom first, into `out` (false: no
/// memory).
fn flatten(visual: Obj, x: f32, y: f32, out: &mut Vec<Item>) -> bool {
    let v = tree_of(visual);
    let (x, y) = (x + v.x, y + v.y);
    if let Some((chain, named)) = &v.content {
        if out.try_reserve(1).is_err() {
            return false;
        }
        let at = |v: f32| if v < 0.0 { (v - 0.5) as i32 } else { (v + 0.5) as i32 };
        out.push(Item { chain: chain.clone(), named: *named, x: at(x), y: at(y) });
    }
    v.children.iter().all(|c| flatten(c.0, x, y, out))
}

// ---- The device ----------------------------------------------------------------

#[repr(C)]
struct Device {
    hdr: Header,
}

/// DCompositionCreateDevice(dxgiDevice, iid, dcompositionDevice): with or
/// without a device to draw surfaces with, of which there are none.
#[unsafe(no_mangle)]
pub extern "system" fn DCompositionCreateDevice(
    _dxgi: *mut c_void,
    iid: *const u8,
    out: *mut *mut c_void,
) -> i32 {
    clear(out);
    let mut made = null_mut();
    let mut r = give(&mut made, Device { hdr: Header::new(&DEVICE) });
    if r == S_OK {
        r = device_query(made, iid.cast(), out);
        release::<Device>(made);
    }
    answered(b"DCompositionCreateDevice", r)
}

fn no_device(name: &[u8], out: *mut *mut c_void) -> i32 {
    clear(out);
    unsupported(name);
    DXGI_ERROR_UNSUPPORTED
}

/// DCompositionCreateDevice2(renderingDevice, iid, dcompositionDevice).
#[unsafe(no_mangle)]
pub extern "system" fn DCompositionCreateDevice2(
    _device: *mut c_void,
    _iid: *const u8,
    out: *mut *mut c_void,
) -> i32 {
    no_device(b"dcomp.dll!DCompositionCreateDevice2", out)
}

/// DCompositionCreateDevice3(renderingDevice, iid, dcompositionDevice).
#[unsafe(no_mangle)]
pub extern "system" fn DCompositionCreateDevice3(
    _device: *mut c_void,
    _iid: *const u8,
    out: *mut *mut c_void,
) -> i32 {
    no_device(b"dcomp.dll!DCompositionCreateDevice3", out)
}

/// DCompositionCreateSurfaceHandle(desiredAccess, securityAttributes,
/// surfaceHandle).
#[unsafe(no_mangle)]
pub extern "system" fn DCompositionCreateSurfaceHandle(
    _access: u32,
    _security: *mut c_void,
    handle: *mut *mut c_void,
) -> i32 {
    no_device(b"dcomp.dll!DCompositionCreateSurfaceHandle", handle)
}

extern "system" fn device_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    query(this, iid, out, &[IID_IUNKNOWN, IID_DEVICE], b"IDCompositionDevice::QueryInterface")
}

/// Commit: this device's targets show their trees as they are now.
extern "system" fn commit(this: Obj) -> HResult {
    // Released after the lock: a swap chain's last reference may be among
    // them.
    let mut before: Vec<Vec<Item>> = Vec::new();
    let r = with(|all| {
        for e in all.iter_mut().filter(|e| e.device == this) {
            let mut items = Vec::new();
            let whole = e.root.as_ref().is_none_or(|r| flatten(r.0, 0.0, 0.0, &mut items));
            if !whole || before.try_reserve(1).is_err() {
                return com::E_OUTOFMEMORY;
            }
            let place = |i: &Item| (i.named, i.x, i.y);
            if !items.iter().map(place).eq(e.items.iter().map(place)) {
                before.push(core::mem::replace(&mut e.items, items));
                compose(e, None);
            }
        }
        for old in before.iter().flatten() {
            if !all.iter().any(|e| e.items.iter().any(|i| i.named == old.named)) {
                Chain::tell(&old.chain, None, 0);
            }
        }
        for i in all.iter().flat_map(|e| &e.items) {
            Chain::tell(&i.chain, Some(shown), 0);
        }
        S_OK
    });
    drop(before);
    r
}

/// A commit is done when it returns.
extern "system" fn wait_for_commit(_this: Obj) -> HResult {
    S_OK
}

/// CheckDeviceState: nothing takes this device away.
extern "system" fn check_state(_this: Obj, valid: *mut i32) -> HResult {
    if valid.is_null() {
        return E_INVALIDARG;
    }
    put(valid, 1);
    S_OK
}

extern "system" fn create_target(this: Obj, hwnd: usize, topmost: i32, out: *mut Obj) -> HResult {
    put(out, null_mut());
    let mut pid = 0;
    // SAFETY: plain calls.
    let (thread, ours, desktop) = unsafe {
        (GetWindowThreadProcessId(hwnd, &mut pid), GetCurrentProcessId(), GetDesktopWindow())
    };
    if out.is_null() || hwnd == 0 || thread == 0 || hwnd == desktop {
        return E_INVALIDARG;
    }
    if pid != ours {
        return E_ACCESSDENIED;
    }
    let topmost = topmost != 0;
    let r = with(|all| {
        if all.iter().any(|e| (e.hwnd, e.topmost) == (hwnd, topmost)) {
            return ALREADY_COMPOSED;
        }
        if all.try_reserve(1).is_err() {
            return com::E_OUTOFMEMORY;
        }
        let mut made = null_mut();
        let r = give(&mut made, Target { hdr: Header::new(&TARGET), device: ComRef::new(this) });
        if r == S_OK {
            all.push(Entry {
                target: made,
                device: this,
                hwnd,
                topmost,
                root: None,
                items: Vec::new(),
                size: (0, 0),
            });
            put(out, made);
        }
        r
    });
    answered(b"IDCompositionDevice::CreateTargetForHwnd", r)
}

extern "system" fn create_visual(_this: Obj, out: *mut Obj) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let tree = Tree { x: 0.0, y: 0.0, content: None, children: Vec::new(), parent: null_mut() };
    give(out, Visual { hdr: Header::new(&VISUAL), tree: core::cell::UnsafeCell::new(tree) })
}

mod device {
    crate::unimplemented_methods! { "IDCompositionDevice":
        GetFrameStatistics(a),
        CreateSurface(a, b, c, d, e),
        CreateVirtualSurface(a, b, c, d, e),
        CreateSurfaceFromHandle(a, b),
        CreateSurfaceFromHwnd(a, b),
        CreateTranslateTransform(a),
        CreateScaleTransform(a),
        CreateRotateTransform(a),
        CreateSkewTransform(a),
        CreateMatrixTransform(a),
        CreateTransformGroup(a, b, c),
        CreateTranslateTransform3D(a),
        CreateScaleTransform3D(a),
        CreateRotateTransform3D(a),
        CreateMatrixTransform3D(a),
        CreateTransform3DGroup(a, b, c),
        CreateEffectGroup(a),
        CreateRectangleClip(a),
        CreateAnimation(a),
    }
}

static DEVICE: VTable<27> = VTable([
    device_query as *const (),
    add_ref as *const (),
    release::<Device> as *const (),
    commit as *const (),
    wait_for_commit as *const (),
    device::GetFrameStatistics as *const (),
    create_target as *const (),
    create_visual as *const (),
    device::CreateSurface as *const (),
    device::CreateVirtualSurface as *const (),
    device::CreateSurfaceFromHandle as *const (),
    device::CreateSurfaceFromHwnd as *const (),
    device::CreateTranslateTransform as *const (),
    device::CreateScaleTransform as *const (),
    device::CreateRotateTransform as *const (),
    device::CreateSkewTransform as *const (),
    device::CreateMatrixTransform as *const (),
    device::CreateTransformGroup as *const (),
    device::CreateTranslateTransform3D as *const (),
    device::CreateScaleTransform3D as *const (),
    device::CreateRotateTransform3D as *const (),
    device::CreateMatrixTransform3D as *const (),
    device::CreateTransform3DGroup as *const (),
    device::CreateEffectGroup as *const (),
    device::CreateRectangleClip as *const (),
    device::CreateAnimation as *const (),
    check_state as *const (),
]);

// ---- Targets -------------------------------------------------------------------

#[repr(C)]
struct Target {
    hdr: Header,
    device: ComRef,
}

impl Drop for Target {
    /// What the target showed goes with it, at once.
    fn drop(&mut self) {
        let this: Obj = core::ptr::from_mut(self).cast();
        let gone = with(|all| {
            let at = all.iter().position(|e| e.target == this)?;
            let mut e = all.swap_remove(at);
            if let Some(r) = &e.root {
                tree_of(r.0).parent = null_mut();
            }
            let items = core::mem::take(&mut e.items);
            compose(&mut e, None);
            for i in &items {
                if !all.iter().any(|e| e.items.iter().any(|j| j.named == i.named)) {
                    Chain::tell(&i.chain, None, 0);
                }
            }
            Some((e, items))
        });
        drop(gone);
    }
}

extern "system" fn target_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    query(this, iid, out, &[IID_IUNKNOWN, IID_TARGET], b"IDCompositionTarget::QueryInterface")
}

/// SetRoot: a visual hangs in one place only.
extern "system" fn set_root(this: Obj, visual: Obj) -> HResult {
    let old = with(|all| {
        let e = all.iter_mut().find(|e| e.target == this).ok_or(E_INVALIDARG)?;
        if !visual.is_null() {
            let v = tree_of(visual);
            if !v.parent.is_null() && v.parent != this {
                return Err(E_INVALIDARG);
            }
        }
        if let Some(r) = &e.root {
            tree_of(r.0).parent = null_mut();
        }
        let new = (!visual.is_null()).then(|| ComRef::new(visual));
        if let Some(r) = &new {
            tree_of(r.0).parent = this;
        }
        Ok(core::mem::replace(&mut e.root, new))
    });
    old.err().unwrap_or(S_OK)
}

static TARGET: VTable<4> = VTable([
    target_query as *const (),
    add_ref as *const (),
    release::<Target> as *const (),
    set_root as *const (),
]);

// ---- Visuals -------------------------------------------------------------------

#[repr(C)]
struct Visual {
    hdr: Header,
    tree: core::cell::UnsafeCell<Tree>,
}

struct Tree {
    x: f32,
    y: f32,
    /// The swap chain (gala's face) and the one the program knows.
    content: Option<(ComRef, Obj)>,
    /// Bottom first.
    children: Vec<ComRef>,
    /// The visual or target it hangs in.
    parent: Obj,
}

/// What a visual holds; only under the targets' lock (`with`).
#[allow(clippy::mut_from_ref)]
fn tree_of(this: Obj) -> &'static mut Tree {
    // SAFETY: one of our visuals, alive (the caller or its parent holds
    // it), and nobody else is in it: `with`'s lock is held.
    unsafe { &mut *(*(this as *const Visual)).tree.get() }
}

impl Drop for Visual {
    fn drop(&mut self) {
        for c in &self.tree.get_mut().children {
            with(|_| tree_of(c.0).parent = null_mut());
        }
    }
}

extern "system" fn visual_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    query(this, iid, out, &[IID_IUNKNOWN, IID_VISUAL], b"IDCompositionVisual::QueryInterface")
}

extern "system" fn set_x(this: Obj, x: f32) -> HResult {
    with(|_| tree_of(this).x = x);
    S_OK
}

extern "system" fn set_y(this: Obj, y: f32) -> HResult {
    with(|_| tree_of(this).y = y);
    S_OK
}

extern "system" fn set_content(this: Obj, content: Obj) -> HResult {
    let new = if content.is_null() {
        None
    } else {
        // A swap chain is one object whichever face it is given by.
        match (ComRef::query(content, &IID_GALA_CHAIN), ComRef::query(content, &IID_IUNKNOWN)) {
            (Some(chain), Some(named)) => Some((chain, named.0)),
            _ => return E_INVALIDARG,
        }
    };
    let old = with(|_| core::mem::replace(&mut tree_of(this).content, new));
    drop(old);
    S_OK
}

/// AddVisual(visual, insertAbove, referenceVisual): next to
/// `referenceVisual`, or with none above or below every other child.
extern "system" fn add_visual(this: Obj, child: Obj, above: i32, beside: Obj) -> HResult {
    if child.is_null() || child == this {
        return E_INVALIDARG;
    }
    with(|_| {
        let v = tree_of(this);
        if !tree_of(child).parent.is_null() || v.children.try_reserve(1).is_err() {
            return E_INVALIDARG;
        }
        let at = if beside.is_null() {
            if above != 0 { v.children.len() } else { 0 }
        } else {
            let Some(i) = v.children.iter().position(|c| c.0 == beside) else {
                return E_INVALIDARG;
            };
            i + usize::from(above != 0)
        };
        v.children.insert(at, ComRef::new(child));
        tree_of(child).parent = this;
        S_OK
    })
}

extern "system" fn remove_visual(this: Obj, child: Obj) -> HResult {
    let gone = with(|_| {
        let v = tree_of(this);
        let at = v.children.iter().position(|c| c.0 == child)?;
        tree_of(child).parent = null_mut();
        Some(v.children.remove(at))
    });
    if gone.is_some() { S_OK } else { E_INVALIDARG }
}

extern "system" fn remove_all(this: Obj) -> HResult {
    let gone = with(|_| {
        let v = tree_of(this);
        v.children.iter().for_each(|c| tree_of(c.0).parent = null_mut());
        core::mem::take(&mut v.children)
    });
    drop(gone);
    S_OK
}

mod visual {
    crate::unimplemented_methods! { "IDCompositionVisual":
        SetOffsetXAnimation(a),
        SetOffsetYAnimation(a),
        SetTransformObject(a),
        SetTransform(a),
        SetTransformParent(a),
        SetEffect(a),
        SetBitmapInterpolationMode(a),
        SetBorderMode(a),
        SetClipObject(a),
        SetClip(a),
        SetCompositeMode(a),
    }
}

/// Overloads stand in the order the Microsoft compiler gives them: the
/// last declared first.
static VISUAL: VTable<20> = VTable([
    visual_query as *const (),
    add_ref as *const (),
    release::<Visual> as *const (),
    visual::SetOffsetXAnimation as *const (),
    set_x as *const (),
    visual::SetOffsetYAnimation as *const (),
    set_y as *const (),
    visual::SetTransformObject as *const (),
    visual::SetTransform as *const (),
    visual::SetTransformParent as *const (),
    visual::SetEffect as *const (),
    visual::SetBitmapInterpolationMode as *const (),
    visual::SetBorderMode as *const (),
    visual::SetClipObject as *const (),
    visual::SetClip as *const (),
    set_content as *const (),
    add_visual as *const (),
    remove_visual as *const (),
    remove_all as *const (),
    visual::SetCompositeMode as *const (),
]);
