//! gala's msctf.dll (the Text Services Framework): the input scope
//! functions programs call on their edit windows (Delphi's VCL looks up
//! SetInputScope; Inno Setup), and the class TF_ThreadMgr, which a
//! program asks ole32 for while it starts up (Word's shared code does,
//! and MSO throws the REGDB_E_CLASSNOTREG of an unregistered class
//! without catching it).
//!
//! gala has no text services -- no input method, no handwriting, no
//! speech -- to tell what a window expects, so a window's input scopes
//! are accepted and have no effect, and nothing ever calls a program's
//! sinks. What the thread manager does keep is the bookkeeping a
//! program's own code depends on: client ids, document managers, a
//! context stack and the focus (`tsf`, ARCHITECTURE "The Text Services
//! Framework"). Everything that would need a text service records what
//! was asked and answers E_NOTIMPL, so a program that needs more than
//! bookkeeping says so in the log.

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

extern crate alloc;

use alloc::string::String;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use gala_heap as _;

mod tsf;

// The 32-bit build (SysWOW64) takes the memory routines, 64-bit
// division helpers and unwind personality from ntrt's x86 runtime
// (ARCHITECTURE "Plan: WOW64").
#[cfg(target_arch = "x86")]
use ntrt as _;

/// MSVC-target codegen references this marker symbol directly, so it cannot
/// come from an import.
#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

// The C runtime helpers the compiler may call, exported by ntdll.
#[cfg(not(target_arch = "x86"))]
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
    // MSVC-target unwind tables reference it (gala's ntdll provides it).
    fn __CxxFrameHandler3();
    fn __chkstk();
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "user32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "user32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn IsWindow(hwnd: usize) -> i32;
}

// The thread's manager lives in a TLS slot, and the ledger comes from
// ntdll (kernel32 imports it from there too).
#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn TlsAlloc() -> u32;
    fn TlsGetValue(index: u32) -> *mut c_void;
    fn TlsSetValue(index: u32, value: *mut c_void) -> i32;
    fn ExitProcess(code: u32) -> !;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
}

pub type HResult = i32;
pub type Guid = [u8; 16];

pub const S_OK: HResult = 0;
pub const S_FALSE: HResult = 1;
pub const E_NOTIMPL: HResult = 0x8000_4001u32 as i32;
pub const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
pub const E_POINTER: HResult = 0x8000_4003u32 as i32;
pub const E_INVALIDARG: HResult = 0x8007_0057u32 as i32;
pub const E_OUTOFMEMORY: HResult = 0x8007_000Eu32 as i32;
const CLASS_E_NOAGGREGATION: HResult = 0x8004_0110u32 as i32;
const CLASS_E_CLASSNOTAVAILABLE: HResult = 0x8004_0111u32 as i32;

/// The ledger's kinds (GalaRecordMissing's codes).
pub const LEDGER_UNSUPPORTED: u32 = 2;
pub const LEDGER_NOT_IMPLEMENTED: u32 = 3;
pub const LEDGER_OTHER: u32 = 5;
pub const LEDGER_REACHED: u32 = 9;

/// Records `msctf.dll!<what>` in the ledger (printable ASCII; cut at 96
/// bytes).
pub fn record(what: &[u8], kind: u32, detail: u64) {
    let mut name = [0u8; 96];
    let mut n = 0;
    for &b in b"msctf.dll!".iter().chain(what) {
        if n == name.len() {
            break;
        }
        name[n] = match b {
            b'\\' => b'/',
            b'"' => b'\'',
            0x20..=0x7e => b,
            _ => b'?',
        };
        n += 1;
    }
    // SAFETY: a valid buffer.
    unsafe { GalaRecordMissing(name.as_ptr(), n, kind, detail) };
}

/// Records a GUID a call named: `<what> {xxxxxxxx-...}` (the whole one:
/// its first dword alone does not name it), the first dword as detail.
pub fn record_iid(what: &str, g: &Guid) {
    let mut s = String::from(what);
    s.push_str(" {");
    let hex = |s: &mut String, b: u8| {
        for n in [b >> 4, b & 15] {
            s.push(char::from(b"0123456789ABCDEF"[usize::from(n)]));
        }
    };
    for i in [3, 2, 1, 0] {
        hex(&mut s, g[i]);
    }
    s.push('-');
    for i in [5, 4] {
        hex(&mut s, g[i]);
    }
    s.push('-');
    for i in [7, 6] {
        hex(&mut s, g[i]);
    }
    s.push('-');
    for (i, &b) in g[8..].iter().enumerate() {
        if i == 2 {
            s.push('-');
        }
        hex(&mut s, b);
    }
    s.push('}');
    record(s.as_bytes(), LEDGER_OTHER, data1(g));
}

/// The first dword of a GUID (a ledger detail).
pub fn data1(g: &Guid) -> u64 {
    u64::from(u32::from_le_bytes([g[0], g[1], g[2], g[3]]))
}

/// Stores `v` at the caller's output, if any.
pub fn put<T>(out: *mut T, v: T) {
    if !out.is_null() {
        // SAFETY: the caller's output.
        unsafe { out.write(v) };
    }
}

/// A new heap object holding `v` (None when out of memory).
pub fn try_box<T>(v: T) -> Option<*mut T> {
    let layout = core::alloc::Layout::new::<T>();
    // SAFETY: a non-zero-sized layout.
    let p = unsafe { alloc::alloc::alloc(layout) }.cast::<T>();
    if p.is_null() {
        return None;
    }
    // SAFETY: fresh memory for one T.
    unsafe { p.write(v) };
    Some(p)
}

/// Frees an object from `try_box`.
///
/// # Safety
/// `p` came from `try_box::<T>` and is not used after.
pub unsafe fn free_box<T>(p: *mut T) {
    // SAFETY: as the caller promises.
    unsafe {
        core::ptr::drop_in_place(p);
        alloc::alloc::dealloc(p.cast(), core::alloc::Layout::new::<T>());
    }
}

pub const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

pub const IID_IUNKNOWN: Guid = guid(0, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_ICLASSFACTORY: Guid = guid(1, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
/// CLSID_TF_ThreadMgr, the class this DLL serves.
const CLSID_TF_THREADMGR: Guid =
    guid(0x529a_9e6b, 0x6587, 0x4f23, [0xab, 0x9e, 0x9c, 0x7d, 0x68, 0x3e, 0x3c, 0x50]);

#[repr(C)]
pub struct VTable<const N: usize>(pub [*const (); N]);
// SAFETY: function pointers only.
unsafe impl<const N: usize> Sync for VTable<N> {}

// ---- The thread's manager, in a TLS slot ----

/// The TLS slot holding this thread's manager, allocated on first use.
/// Zero means "not allocated yet"; TlsAlloc's failure is
/// TLS_OUT_OF_INDEXES, so the index is kept one higher than it is.
static SLOT: AtomicU32 = AtomicU32::new(0);

fn slot() -> u32 {
    let have = SLOT.load(Ordering::Acquire);
    if have != 0 {
        return have - 1;
    }
    // SAFETY: plain call.
    let fresh = unsafe { TlsAlloc() };
    if fresh == u32::MAX {
        record(b"TlsAlloc(no slot for the thread manager)", LEDGER_OTHER, 0);
        return u32::MAX;
    }
    match SLOT.compare_exchange(0, fresh + 1, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => fresh,
        // Another thread got there first; this slot is then spare, and
        // leaking one index is better than freeing a slot the winner may
        // already be writing to.
        Err(won) => won - 1,
    }
}

/// This thread's manager, or null when it has none.
pub(crate) fn thread_mgr() -> *mut tsf::ThreadMgr {
    let index = slot();
    if index == u32::MAX {
        return ptr::null_mut();
    }
    // SAFETY: plain call with an allocated index.
    unsafe { TlsGetValue(index) }.cast::<tsf::ThreadMgr>()
}

/// Remembers `mgr` as this thread's manager (false when there is no slot
/// to remember it in).
pub(crate) fn remember_thread_mgr(mgr: *mut tsf::ThreadMgr) -> bool {
    let index = slot();
    if index == u32::MAX {
        return false;
    }
    // SAFETY: plain call with an allocated index.
    unsafe { TlsSetValue(index, mgr.cast()) != 0 }
}

/// Forgets this thread's manager as its last reference goes.
pub(crate) fn forget_thread_mgr(mgr: *mut tsf::ThreadMgr) {
    let index = slot();
    if index != u32::MAX && thread_mgr() == mgr {
        // SAFETY: plain call with an allocated index.
        unsafe { TlsSetValue(index, ptr::null_mut()) };
    }
}

// ---- The input scope functions ----

fn window(hwnd: usize) -> i32 {
    // SAFETY: plain call.
    if hwnd != 0 && unsafe { IsWindow(hwnd) } != 0 { S_OK } else { E_INVALIDARG }
}

/// SetInputScope(hwnd, scope): S_OK for a window (nothing reads it).
#[unsafe(no_mangle)]
pub extern "system" fn SetInputScope(hwnd: usize, _scope: i32) -> i32 {
    window(hwnd)
}

/// SetInputScopes(hwnd, scopes, count, phrases, phrase_count, regex,
/// speech): S_OK for a window (nothing reads them).
#[unsafe(no_mangle)]
pub extern "system" fn SetInputScopes(
    hwnd: usize,
    _scopes: *const i32,
    _count: u32,
    _phrases: *const *const u16,
    _phrase_count: u32,
    _regex: *const u16,
    _speech: *const u16,
) -> i32 {
    window(hwnd)
}

// ---- The class object ----

extern "system" fn factory_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() || riid.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID.
    let iid = unsafe { *riid };
    if iid == IID_IUNKNOWN || iid == IID_ICLASSFACTORY {
        put(out, this);
        S_OK
    } else {
        record_iid("QI? the TF_ThreadMgr class object", &iid);
        put(out, ptr::null_mut());
        E_NOINTERFACE
    }
}

/// The class object is static: its references are not counted.
extern "system" fn factory_add_ref(_this: *mut c_void) -> u32 {
    2
}
extern "system" fn factory_release(_this: *mut c_void) -> u32 {
    1
}

/// CreateInstance: this thread's manager. With an outer object Windows
/// serves the inner IUnknown and refuses every other interface; gala
/// serves the same manager, whose QueryInterface does not delegate to
/// the outer -- recorded, so a program that really aggregates shows.
extern "system" fn factory_create(
    _this: *mut c_void,
    outer: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    if !outer.is_null() {
        if riid.is_null() {
            return E_POINTER;
        }
        // SAFETY: the caller's IID.
        if unsafe { *riid } != IID_IUNKNOWN {
            return CLASS_E_NOAGGREGATION;
        }
        record(
            b"the thread manager(aggregated: the inner does not delegate)",
            LEDGER_UNSUPPORTED,
            0,
        );
    }
    tsf::new_thread_mgr(riid, out)
}

extern "system" fn factory_lock(_this: *mut c_void, _lock: i32) -> HResult {
    S_OK
}

static FACTORY_VTABLE: VTable<5> = VTable([
    factory_query as *const (),
    factory_add_ref as *const (),
    factory_release as *const (),
    factory_create as *const (),
    factory_lock as *const (),
]);

#[repr(C)]
struct Factory {
    vtable: *const VTable<5>,
}
// SAFETY: an immutable pointer to a static.
unsafe impl Sync for Factory {}
static FACTORY: Factory = Factory { vtable: &FACTORY_VTABLE };

/// DllGetClassObject: the class object of TF_ThreadMgr; another class is
/// recorded, CLASS_E_CLASSNOTAVAILABLE.
#[unsafe(no_mangle)]
pub extern "system" fn DllGetClassObject(
    clsid: *const Guid,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() || clsid.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    // SAFETY: the caller's CLSID.
    let c = unsafe { *clsid };
    if c != CLSID_TF_THREADMGR {
        record(b"DllGetClassObject(class)", LEDGER_UNSUPPORTED, data1(&c));
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    factory_query(&FACTORY as *const Factory as *mut c_void, riid, out)
}

/// DllCanUnloadNow: S_FALSE (gala does not unload msctf).
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HResult {
    S_FALSE
}

/// The DLL entry point: nothing to set up.
#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup(_instance: usize, _reason: u32, _reserved: usize) -> i32 {
    1
}

/// A panic is a bug (or the heap ran out): its location goes to the
/// ledger (`msctf.dll!panic <file>`, the line as detail) and the process
/// ends with STATUS_STACK_BUFFER_OVERRUN (fail-fast), as gala's other
/// DLLs do. A DLL that spun here instead would hang the program with
/// nothing written down.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let mut text = [0u8; 80];
    let mut n = 0;
    let line = info.location().map_or(0, |l| {
        for &b in b"panic ".iter().chain(l.file().as_bytes()) {
            if n < text.len() {
                text[n] = b;
                n += 1;
            }
        }
        l.line()
    });
    record(&text[..n], LEDGER_OTHER, line.into());
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
