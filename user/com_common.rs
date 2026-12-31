//! What gala's software Direct3D 11, DXGI and DirectComposition (d3d11,
//! dxgi, dcomp) share, a module of each (`#[path]`): COM objects of a
//! vtable and a count, the ledger's rows, and the two interfaces of
//! gala's own the three meet through (`Pixels`, `Chain`). The crate root
//! includes `gpu_common.rs` and names the DLL (`DLL`).

// Each DLL uses its part.
#![allow(dead_code)]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::GalaRecordMissing;

// The memory routines, and the frame handler that code built to abort
// only names, come from gala's ntdll (as other DLLs on `alloc`
// take them).
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
    fn __CxxFrameHandler3();
}

pub type HResult = i32;
pub type Guid = [u8; 16];
pub type Obj = *mut c_void;

pub const S_OK: HResult = 0;
pub const E_NOTIMPL: HResult = 0x8000_4001_u32 as i32;
pub const E_NOINTERFACE: HResult = 0x8000_4002_u32 as i32;
pub const E_OUTOFMEMORY: HResult = 0x8007_000e_u32 as i32;

const LEDGER_UNSUPPORTED: u32 = 2;
const LEDGER_NOT_IMPLEMENTED: u32 = 3;
/// A call this DLL answered, the HRESULT its detail (0 for success).
const LEDGER_ANSWERED: u32 = 14;

fn record(what: &[u8], kind: u32, detail: u64) {
    let mut name = [0u8; 96];
    let mut n = 0;
    for &b in crate::DLL.iter().chain(b"!").chain(what).take(name.len()) {
        name[n] = b;
        n += 1;
    }
    // SAFETY: a valid buffer; the service only reads it.
    unsafe { GalaRecordMissing(name.as_ptr(), n, kind, detail) };
}

/// Something this DLL does not support, with a detail.
pub fn gap(what: &[u8], detail: u64) {
    record(what, LEDGER_UNSUPPORTED, detail);
}

/// A call that was answered, with what: how far a program got.
pub fn answered(what: &[u8], hr: HResult) -> HResult {
    record(what, LEDGER_ANSWERED, hr as u32 as u64);
    hr
}

/// A method gala does not implement.
pub fn not_implemented(what: &[u8]) -> HResult {
    record(what, LEDGER_NOT_IMPLEMENTED, 0);
    E_NOTIMPL
}

/// The bytes of a GUID given as DEFINE_GUID does.
pub const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    let (a, b, c) = (d1.to_le_bytes(), d2.to_le_bytes(), d3.to_le_bytes());
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

pub const IID_IUNKNOWN: Guid = guid(0, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);

/// The caller's value (None for NULL).
pub fn read<T>(p: *const T) -> Option<T> {
    // SAFETY: the caller's value of type T.
    (!p.is_null()).then(|| unsafe { p.read_unaligned() })
}

/// Stores `v` at the caller's output, if any.
pub fn put<T>(out: *mut T, v: T) {
    if !out.is_null() {
        // SAFETY: the caller's output.
        unsafe { out.write_unaligned(v) };
    }
}

/// QueryInterface of an object whose one face has the interfaces `known`:
/// any other is in the ledger as `what` with the IID's first 8 bytes.
pub fn query(this: Obj, iid: *const Guid, out: *mut Obj, known: &[Guid], what: &[u8]) -> HResult {
    put(out, core::ptr::null_mut());
    let Some(id) = read(iid).filter(|_| !out.is_null()) else { return crate::E_INVALIDARG };
    if !known.contains(&id) {
        gap(what, u64::from_le_bytes([id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]]));
        return E_NOINTERFACE;
    }
    com_add_ref(this);
    put(out, this);
    S_OK
}

/// A vtable: the methods' addresses, in the interface's order.
#[repr(C)]
pub struct VTable<const N: usize>(pub [*const (); N]);
// SAFETY: function addresses only, never written.
unsafe impl<const N: usize> Sync for VTable<N> {}

/// What every object starts with.
#[repr(C)]
pub struct Header {
    pub vtbl: *const (),
    pub refs: AtomicU32,
}

impl Header {
    pub const fn new<const N: usize>(vtbl: &'static VTable<N>) -> Self {
        Header { vtbl: (vtbl as *const VTable<N>).cast(), refs: AtomicU32::new(1) }
    }
}

/// Boxes `v` and hands it to the caller's `out` (E_OUTOFMEMORY when there
/// is no memory, `out` then NULL).
pub fn give<T>(out: *mut Obj, v: T) -> HResult {
    let layout = core::alloc::Layout::new::<T>();
    // SAFETY: a non-zero-sized layout (every object has a header).
    let p = unsafe { alloc::alloc::alloc(layout) }.cast::<T>();
    if p.is_null() {
        put(out, core::ptr::null_mut());
        return E_OUTOFMEMORY;
    }
    // SAFETY: fresh memory for one T.
    unsafe { p.write(v) };
    put(out, p.cast());
    S_OK
}

/// IUnknown::AddRef of this DLL's objects.
pub extern "system" fn add_ref(this: Obj) -> u32 {
    // SAFETY: one of our objects: it starts with a Header.
    unsafe { (*(this as *const Header)).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

/// IUnknown::Release of this DLL's objects of type `T`.
pub extern "system" fn release<T>(this: Obj) -> u32 {
    // SAFETY: one of our objects: it starts with a Header.
    let left = unsafe { (*(this as *const Header)).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if left == 0 {
        // SAFETY: the last reference is gone; `give` boxed it as a T.
        unsafe {
            core::ptr::drop_in_place(this.cast::<T>());
            alloc::alloc::dealloc(this.cast(), core::alloc::Layout::new::<T>());
        }
    }
    left
}

/// Slot `i` of COM object `o`'s vtable.
fn slot(o: Obj, i: usize) -> *const () {
    // SAFETY: a COM object: its first field points at its vtable, which
    // has at least the slots of the interface it was given as.
    unsafe { *(*(o as *const *const *const ())).add(i) }
}

fn com_add_ref(o: Obj) {
    // SAFETY: IUnknown::AddRef's signature.
    let f: extern "system" fn(Obj) -> u32 = unsafe { core::mem::transmute(slot(o, 1)) };
    f(o);
}

/// A counted reference to a COM object.
pub struct ComRef(pub Obj);

impl ComRef {
    /// A new reference to `o`.
    pub fn new(o: Obj) -> ComRef {
        com_add_ref(o);
        ComRef(o)
    }

    /// `o` as interface `iid` (None: it has not got it).
    pub fn query(o: Obj, iid: &Guid) -> Option<ComRef> {
        if o.is_null() {
            return None;
        }
        // SAFETY: IUnknown::QueryInterface's signature.
        let f: extern "system" fn(Obj, *const Guid, *mut Obj) -> HResult =
            unsafe { core::mem::transmute(slot(o, 0)) };
        let mut out = core::ptr::null_mut();
        (f(o, iid, &mut out) == S_OK && !out.is_null()).then(|| ComRef(out))
    }
}

impl ComRef {
    /// How many references the object has, this one among them.
    pub fn count(self) -> u32 {
        // SAFETY: IUnknown::AddRef's signature.
        let f: extern "system" fn(Obj) -> u32 = unsafe { core::mem::transmute(slot(self.0, 1)) };
        let n = f(self.0) - 1;
        drop(ComRef(self.0));
        n
    }
}

impl Clone for ComRef {
    fn clone(&self) -> ComRef {
        ComRef::new(self.0)
    }
}

impl Drop for ComRef {
    fn drop(&mut self) {
        // SAFETY: IUnknown::Release's signature.
        let f: extern "system" fn(Obj) -> u32 = unsafe { core::mem::transmute(slot(self.0, 2)) };
        f(self.0);
    }
}

/// A rectangle: left, top, right, bottom (a RECT). Empty when it has no
/// width or height.
pub type Rect = [i32; 4];

pub fn is_empty(r: Rect) -> bool {
    r[0] >= r[2] || r[1] >= r[3]
}

pub fn intersect(a: Rect, b: Rect) -> Rect {
    [a[0].max(b[0]), a[1].max(b[1]), a[2].min(b[2]), a[3].min(b[3])]
}

/// The smallest rectangle around both.
pub fn around(a: Rect, b: Rect) -> Rect {
    if is_empty(a) {
        return b;
    }
    if is_empty(b) {
        return a;
    }
    [a[0].min(b[0]), a[1].min(b[1]), a[2].max(b[2]), a[3].max(b[3])]
}

/// Pixels in memory.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bits {
    pub at: *mut u8,
    pub pitch: u32,
    pub width: u32,
    pub height: u32,
    /// A DXGI_FORMAT.
    pub format: u32,
    /// A DXGI_ALPHA_MODE (a swap chain's; 0 for a texture).
    pub alpha: u32,
}

/// gala's own interface of its Direct3D 11 textures: the memory behind
/// one, for dxgi's swap chains, whose buffers change places under the
/// texture objects a program holds.
pub struct Pixels;

pub const IID_GALA_PIXELS: Guid =
    guid(0x6b1e_0c52, 0x5b7b, 0x4d0e, [0x9f, 0x31, 0x67, 0x61, 0x6c, 0x61, 0x00, 0x01]);
/// The same of a swap chain's: what it shows, and who is told of a new
/// picture.
pub const IID_GALA_CHAIN: Guid =
    guid(0x6b1e_0c52, 0x5b7b, 0x4d0e, [0x9f, 0x31, 0x67, 0x61, 0x6c, 0x61, 0x00, 0x02]);

impl Pixels {
    /// The texture's memory.
    pub fn bits(t: &ComRef) -> Bits {
        // SAFETY: slot 3 of IID_GALA_PIXELS.
        let f: extern "system" fn(Obj, *mut Bits) = unsafe { core::mem::transmute(slot(t.0, 3)) };
        let mut b =
            Bits { at: core::ptr::null_mut(), pitch: 0, width: 0, height: 0, format: 0, alpha: 0 };
        f(t.0, &mut b);
        b
    }

    /// The two textures (of one size and format) exchange their memory.
    pub fn exchange(a: &ComRef, b: &ComRef) {
        // SAFETY: slot 4 of IID_GALA_PIXELS.
        let f: extern "system" fn(Obj, Obj) = unsafe { core::mem::transmute(slot(a.0, 4)) };
        f(a.0, b.0);
    }

    /// The rectangle around everything written since it was last asked.
    pub fn written(t: &ComRef) -> Rect {
        // SAFETY: slot 5 of IID_GALA_PIXELS.
        let f: extern "system" fn(Obj, *mut Rect) = unsafe { core::mem::transmute(slot(t.0, 5)) };
        let mut r = [0; 4];
        f(t.0, &mut r);
        r
    }
}

/// Told of a swap chain's new picture: the pointer it was given, the
/// swap chain and the part that is new.
pub type Shown = extern "system" fn(usize, Obj, *const Rect);

pub struct Chain;

impl Chain {
    /// The picture presented last (None before the first).
    pub fn front(c: &ComRef) -> Option<Bits> {
        // SAFETY: slot 3 of IID_GALA_CHAIN.
        let f: extern "system" fn(Obj, *mut Bits) -> HResult =
            unsafe { core::mem::transmute(slot(c.0, 3)) };
        let mut b =
            Bits { at: core::ptr::null_mut(), pitch: 0, width: 0, height: 0, format: 0, alpha: 0 };
        (f(c.0, &mut b) == S_OK).then_some(b)
    }

    /// `shown` (with `with`) is told of every picture presented from now
    /// on (None: nobody).
    pub fn tell(c: &ComRef, shown: Option<Shown>, with: usize) {
        // SAFETY: slot 4 of IID_GALA_CHAIN.
        let f: extern "system" fn(Obj, Option<Shown>, usize) =
            unsafe { core::mem::transmute(slot(c.0, 4)) };
        f(c.0, shown, with);
    }
}

/// `(Name, arguments)` pairs become methods nothing implements: each
/// records itself (`<dll>!<interface>::<Name>`) and returns E_NOTIMPL.
/// The arguments are counted because an x86 method takes its own off the
/// stack.
#[macro_export]
macro_rules! unimplemented_methods {
    ($iface:literal: $($name:ident($($arg:ident),*)),* $(,)?) => {
        $(pub extern "system" fn $name(_this: $crate::com::Obj, $($arg: usize),*) -> i32 {
            $(let _ = $arg;)*
            $crate::com::not_implemented(concat!($iface, "::", stringify!($name)).as_bytes())
        })*
    };
}
