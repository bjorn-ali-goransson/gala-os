//! gala's propsys.dll: the property system's helpers (ARCHITECTURE
//! "propsys"). What programs import from it by their import table stops
//! them from loading when it is missing: Chromium's setup.exe does, for the
//! class id it writes into the Start menu's shortcut
//! (InitPropVariantFromCLSID).
//!
//! Here: PROPVARIANTs made of a class id and of strings, and the property
//! store in memory (PSCreateMemoryPropertyStore), all as Windows answers
//! (`browser_setup_test`). Not here: the property schema (names, labels and
//! types of properties: PSGetPropertyKeyFromName and what builds on it), the
//! conversions between variants, and the store's other interfaces (named
//! properties, a state per property, serialized storage): each is a row in
//! the ledger when a program asks, an export by the loader's.

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

extern crate alloc;

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use gala_heap as _;
use gala_lock::Lock;

// The 32-bit build (SysWOW64) takes the memory routines, 64-bit
// division helpers and unwind personality from ntrt's x86 runtime
// (ARCHITECTURE "Plan: WOW64").
#[cfg(target_arch = "x86")]
use ntrt as _;

// The x64 build's memory routines come from gala's ntdll (as other DLLs
// on `alloc` take them).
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
    // The stack probe for frames over a page (ntdll exports it).
    fn __chkstk();
}

/// MSVC-target codegen references this marker symbol directly (ntrt's
/// x86 runtime defines it on x86).
#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

type HResult = i32;
type Guid = [u8; 16];

const S_OK: HResult = 0;
const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
const E_POINTER: HResult = 0x8000_4003u32 as i32;
const E_OUTOFMEMORY: HResult = 0x8007_000Eu32 as i32;
const E_INVALIDARG: HResult = 0x8007_0057u32 as i32;

const VT_EMPTY: u16 = 0;
const VT_LPWSTR: u16 = 31;
const VT_CLSID: u16 = 72;
const VT_VECTOR: u16 = 0x1000;

/// PROPVARIANT: the type, three reserved words, the value (a counted
/// array is a ULONG and a pointer).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PropVariant {
    vt: u16,
    reserved: [u16; 3],
    value: [usize; 2],
}

const EMPTY: PropVariant = PropVariant { vt: VT_EMPTY, reserved: [0; 3], value: [0; 2] };

/// PROPERTYKEY: the format id and the property's number.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Key {
    fmtid: Guid,
    pid: u32,
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ole32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ole32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn CoTaskMemAlloc(size: usize) -> *mut u8;
    fn CoTaskMemFree(p: *mut u8);
    fn PropVariantCopy(to: *mut PropVariant, from: *const PropVariant) -> HResult;
    fn PropVariantClear(v: *mut PropVariant) -> HResult;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn ExitProcess(code: u32) -> !;
}

/// The ledger's kinds (GalaRecordMissing's codes).
const LEDGER_UNSUPPORTED: u32 = 2;
const LEDGER_OTHER: u32 = 5;

/// Records `propsys.dll!<what>` in the ledger.
fn record(what: &[u8], kind: u32, detail: u64) {
    let mut name = [0u8; 120];
    let mut n = 0;
    for (to, &b) in name.iter_mut().zip(b"propsys.dll!".iter().chain(what)) {
        *to = if b == b'\\' { b'/' } else { b };
        n += 1;
    }
    // SAFETY: a valid buffer.
    unsafe { GalaRecordMissing(name.as_ptr(), n, kind, detail) };
}

// What Chromium's chrome.dll delay-loads besides (its shortcuts' and
// Explorer windows' properties): a call reports itself and ends the process.
gala_stubs::unimplemented_exports!("propsys.dll":
    PSGetPropertyKeyFromName
    VariantCompare
);

// ---- PROPVARIANTs ----

/// The type and value of the caller's PROPVARIANT: Windows leaves its
/// reserved words and what the type does not use as they were.
fn give(out: *mut PropVariant, vt: u16, value: usize) {
    // SAFETY: the caller's output.
    unsafe {
        (&raw mut (*out).vt).write(vt);
        (&raw mut (*out).value).cast::<usize>().write(value);
    }
}

/// InitPropVariantFromCLSID(clsid, out): a VT_CLSID with its own copy of
/// the class id (from the task allocator, as PropVariantClear frees it).
#[unsafe(no_mangle)]
pub extern "system" fn InitPropVariantFromCLSID(
    clsid: *const Guid,
    out: *mut PropVariant,
) -> HResult {
    if clsid.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: a plain allocation.
    let copy = unsafe { CoTaskMemAlloc(16) };
    if copy.is_null() {
        // SAFETY: the caller's output.
        unsafe { out.write(EMPTY) };
        return E_OUTOFMEMORY;
    }
    // SAFETY: the caller's class id, our 16 bytes.
    unsafe { core::ptr::copy_nonoverlapping(clsid.cast::<u8>(), copy, 16) };
    give(out, VT_CLSID, copy as usize);
    S_OK
}

/// InitPropVariantFromStringVector(strings, count, out): a VT_VECTOR |
/// VT_LPWSTR of copies of the strings (an array even for none, as
/// Windows').
#[unsafe(no_mangle)]
pub extern "system" fn InitPropVariantFromStringVector(
    strings: *const *const u16,
    count: u32,
    out: *mut PropVariant,
) -> HResult {
    if out.is_null() || (strings.is_null() && count != 0) {
        return E_INVALIDARG;
    }
    let n = count as usize;
    // SAFETY: plain allocations, `n` pointers of the caller's to
    // NUL-terminated strings, copies as long as they are; what was copied
    // is freed when one fails.
    unsafe {
        let list = CoTaskMemAlloc(n.saturating_mul(size_of::<usize>()).max(1)).cast::<*mut u8>();
        let mut made = 0;
        while !list.is_null() && made < n {
            let from = *strings.add(made);
            let mut length = 0;
            while *from.add(length) != 0 {
                length += 1;
            }
            let copy = CoTaskMemAlloc(2 * (length + 1));
            if copy.is_null() {
                break;
            }
            core::ptr::copy_nonoverlapping(from.cast::<u8>(), copy, 2 * (length + 1));
            list.add(made).write(copy);
            made += 1;
        }
        if list.is_null() || made < n {
            for i in 0..made {
                CoTaskMemFree(*list.add(i));
            }
            CoTaskMemFree(list.cast());
            out.write(EMPTY);
            return E_OUTOFMEMORY;
        }
        (&raw mut (*out).vt).write(VT_VECTOR | VT_LPWSTR);
        (&raw mut (*out).value).cast::<u32>().write(count);
        (&raw mut (*out).value).cast::<usize>().add(1).write(list as usize);
    }
    S_OK
}

// ---- The property store in memory ----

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
const IID_IPROPERTYSTORE: Guid =
    guid(0x886d_8eeb, 0x8cf2, 0x4446, [0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99]);
/// IAgileObject: a mark (IUnknown's methods alone) that any thread may
/// call the object.
const IID_IAGILEOBJECT: Guid =
    guid(0x94ea_2b94, 0xe9cc, 0x49e0, [0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90]);

#[repr(C)]
struct VTable([*const (); 8]);
// SAFETY: function pointers only.
unsafe impl Sync for VTable {}

/// The store: its properties in the order they were first set, each value
/// its own copy.
#[repr(C)]
struct Store {
    vtable: *const VTable,
    refs: AtomicU32,
    lock: Lock,
    values: UnsafeCell<Vec<(Key, PropVariant)>>,
}

impl Store {
    /// `f` with the properties, alone.
    fn with<R>(this: *mut c_void, f: impl FnOnce(&mut Vec<(Key, PropVariant)>) -> R) -> R {
        // SAFETY: a live store (the caller holds a reference).
        let store = unsafe { &*this.cast::<Store>() };
        // SAFETY: the lock is held for as long as the reference lives.
        store.lock.with(|| f(unsafe { &mut *store.values.get() }))
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        for (_, value) in self.values.get_mut() {
            // SAFETY: a value of ours.
            unsafe { PropVariantClear(value) };
        }
    }
}

extern "system" fn store_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() || riid.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID.
    let iid = unsafe { *riid };
    let known = [IID_IUNKNOWN, IID_IPROPERTYSTORE, IID_IAGILEOBJECT].contains(&iid);
    if known {
        store_add_ref(this);
    } else {
        let first = u32::from_le_bytes([iid[0], iid[1], iid[2], iid[3]]);
        record(b"memory property store(interface)", LEDGER_UNSUPPORTED, first.into());
    }
    // SAFETY: the caller's output.
    unsafe { out.write(if known { this } else { null_mut() }) };
    if known { S_OK } else { E_NOINTERFACE }
}

extern "system" fn store_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live store.
    unsafe { &*this.cast::<Store>() }.refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn store_release(this: *mut c_void) -> u32 {
    let store = this.cast::<Store>();
    // SAFETY: a live store.
    let left = unsafe { &*store }.refs.fetch_sub(1, Ordering::Release) - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: the last reference to a store from
        // PSCreateMemoryPropertyStore's allocation.
        unsafe {
            core::ptr::drop_in_place(store);
            alloc::alloc::dealloc(store.cast(), core::alloc::Layout::new::<Store>());
        }
    }
    left
}

extern "system" fn store_count(this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let n = Store::with(this, |v| v.len() as u32);
    // SAFETY: the caller's output.
    unsafe { out.write(n) };
    S_OK
}

extern "system" fn store_at(this: *mut c_void, index: u32, out: *mut Key) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    match Store::with(this, |v| v.get(index as usize).map(|(k, _)| *k)) {
        Some(key) => {
            // SAFETY: the caller's output.
            unsafe { out.write(key) };
            S_OK
        }
        None => E_INVALIDARG,
    }
}

/// GetValue: a copy of the property's value; VT_EMPTY for one the store
/// does not have.
extern "system" fn store_get(this: *mut c_void, key: *const Key, out: *mut PropVariant) -> HResult {
    if key.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's key and output.
    let key = unsafe {
        out.write(EMPTY);
        *key
    };
    Store::with(this, |v| match v.iter().find(|(k, _)| *k == key) {
        // SAFETY: the caller's output, our value.
        Some((_, value)) => unsafe { PropVariantCopy(out, value) },
        None => S_OK,
    })
}

/// SetValue: the property's value is a copy of the caller's from now on
/// (VT_EMPTY too: the property stays, empty).
extern "system" fn store_set(
    this: *mut c_void,
    key: *const Key,
    value: *const PropVariant,
) -> HResult {
    if key.is_null() || value.is_null() {
        return E_POINTER;
    }
    let mut copy = EMPTY;
    // SAFETY: the caller's value, ours to write.
    let copied = unsafe { PropVariantCopy(&mut copy, value) };
    if copied < 0 {
        return copied;
    }
    // SAFETY: the caller's key.
    let key = unsafe { *key };
    // What is left to free: the value the store had, or the copy when there
    // is no memory to keep it.
    let (mut left, result) = Store::with(this, |v| {
        if let Some(i) = v.iter().position(|(k, _)| *k == key) {
            return (core::mem::replace(&mut v[i].1, copy), S_OK);
        }
        if v.try_reserve(1).is_err() {
            return (copy, E_OUTOFMEMORY);
        }
        v.push((key, copy));
        (EMPTY, S_OK)
    });
    // Outside the lock: an interface's release is a program's code.
    // SAFETY: a value nothing else holds any more.
    unsafe { PropVariantClear(&mut left) };
    result
}

/// Commit: there is nothing to write to.
extern "system" fn store_commit(_this: *mut c_void) -> HResult {
    S_OK
}

static STORE: VTable = VTable([
    store_query as *const (),
    store_add_ref as *const (),
    store_release as *const (),
    store_count as *const (),
    store_at as *const (),
    store_get as *const (),
    store_set as *const (),
    store_commit as *const (),
]);

/// PSCreateMemoryPropertyStore(riid, out): an empty IPropertyStore in
/// memory.
#[unsafe(no_mangle)]
pub extern "system" fn PSCreateMemoryPropertyStore(
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's output; a non-empty layout; fresh memory for one
    // store.
    unsafe {
        out.write(null_mut());
        let store = alloc::alloc::alloc(core::alloc::Layout::new::<Store>()).cast::<Store>();
        if store.is_null() {
            return E_OUTOFMEMORY;
        }
        store.write(Store {
            vtable: &STORE,
            refs: AtomicU32::new(1),
            lock: Lock::new(b"propsys.dll!memory property store"),
            values: UnsafeCell::new(Vec::new()),
        });
        let got = store_query(store.cast(), riid, out);
        store_release(store.cast());
        got
    }
}

/// DllMain (the entry point our link flags name).
#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup(_instance: usize, _reason: u32, _reserved: usize) -> i32 {
    1
}

/// A panic is a bug (or the heap ran out): its location goes to the
/// ledger and the process ends with STATUS_STACK_BUFFER_OVERRUN
/// (fail-fast), as gala's other DLLs do.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let line = info.location().map_or(0, |l| l.line());
    record(b"panic lib.rs", LEDGER_OTHER, line.into());
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
