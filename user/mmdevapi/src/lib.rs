//! gala's mmdevapi.dll: the Multimedia Device API (ROADMAP SND step 2,
//! ARCHITECTURE "Sound"), the class MMDeviceEnumerator registered as an
//! in-process server (the registry seed) and created through ole32's
//! CoCreateInstance and this DLL's DllGetClassObject.
//!
//! The endpoints are the sound device's streams as the kernel lists
//! them (GalaSound's ENDPOINTS): a playback stream is a render endpoint
//! ("Speakers"), a capture stream a capture endpoint ("Microphone"),
//! the first of each the default for every role. IMMDevice's Activate
//! hands IAudioClient (1, 2 and 3) to audioses.dll, which owns the
//! streams; the property store answers the names, the form factor, the
//! endpoint's GUID, its speakers and the engine's device format.
//!
//! Behaviour follows Microsoft's documentation and Wine's conformance
//! tests (dlls/mmdevapi/tests/mmdevenum.c and propstore.c, which run on
//! Windows): the enumerator is one object for the process, a malformed
//! device id is E_INVALIDARG, no endpoint in a direction is E_NOTFOUND,
//! a notification client registered twice is unregistered twice. No
//! notification is ever sent (gala's device does not come and go
//! while it runs); a registration says so in the ledger.

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

extern crate alloc;

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering, fence};

use gala_heap as _;

const DLL_PREFIX: &[u8] = b"mmdevapi.dll!";
include!("../../audio_common.rs");

/// CLSID_MMDeviceEnumerator, the one class this DLL serves.
const CLSID_MMDEVICEENUMERATOR: Guid =
    guid(0xbcde_0395, 0xe52f, 0x467c, [0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e]);
const IID_IMMDEVICEENUMERATOR: Guid =
    guid(0xa956_64d2, 0x9614, 0x4f35, [0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6]);
const IID_IMMDEVICE: Guid =
    guid(0xd666_063f, 0x1587, 0x4e43, [0x81, 0xf1, 0xb9, 0x48, 0xe8, 0x07, 0x36, 0x3f]);
const IID_IMMDEVICECOLLECTION: Guid =
    guid(0x0bd7_a1be, 0x7a1a, 0x44db, [0x83, 0x97, 0xcc, 0x53, 0x92, 0x38, 0x7b, 0x5e]);
const IID_IMMENDPOINT: Guid =
    guid(0x1be0_9788, 0x6894, 0x4089, [0x85, 0x86, 0x9a, 0x2a, 0x6c, 0x26, 0x5a, 0xc5]);
const IID_IPROPERTYSTORE: Guid =
    guid(0x886d_8eeb, 0x8cf2, 0x4446, [0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99]);
const IID_IAUDIOCLIENT: Guid =
    guid(0x1cb9_ad4c, 0xdbfa, 0x4c32, [0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2]);
const IID_IAUDIOCLIENT2: Guid =
    guid(0x7267_78cd, 0xf60a, 0x4eda, [0x82, 0xde, 0xe4, 0x76, 0x10, 0xcd, 0x78, 0xaa]);
const IID_IAUDIOCLIENT3: Guid =
    guid(0x7ed4_ee07, 0x8e67, 0x4cd4, [0x8c, 0x1a, 0x2b, 0x7a, 0x59, 0x87, 0xad, 0x42]);

/// EDataFlow, ERole and the device states (mmdeviceapi.h).
const E_RENDER: u32 = 0;
const E_CAPTURE: u32 = 1;
const E_ALL: u32 = 2;
const ROLE_COUNT: u32 = 3;
const DEVICE_STATE_ACTIVE: u32 = 1;
const DEVICE_STATEMASK_ALL: u32 = 0xf;
/// STGM_READ, STGM_WRITE, STGM_READWRITE.
const STGM_READWRITE: u32 = 2;
const STG_E_ACCESSDENIED: HResult = 0x8003_0005u32 as i32;
/// The variant types the store answers with.
const VT_EMPTY: u16 = 0;
const VT_UI4: u16 = 19;
const VT_LPWSTR: u16 = 31;
const VT_BLOB: u16 = 65;

// audioses.dll serves the audio client (gala's own entry point: Windows'
// mmdevapi reaches its audioses another way, which no program sees).
#[cfg_attr(
    target_arch = "x86",
    link(name = "audioses", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "audioses", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaAudioClientCreate(
        endpoint: u32,
        input: u32,
        riid: *const Guid,
        out: *mut *mut c_void,
    ) -> HResult;
}

// ---- The endpoints ----

/// An endpoint as the device object describes it: the kernel's stream,
/// and its place among the endpoints of its direction (its name).
#[derive(Clone, Copy, Default)]
struct Ep {
    ep: Endpoint,
    index: u32,
}

/// The endpoints now, in the kernel's order, each with its index in its
/// direction.
fn all_endpoints() -> ([Ep; 16], usize) {
    let (eps, n) = endpoints();
    let mut out = [Ep::default(); 16];
    let mut seen = [0u32; 2];
    for (o, e) in out.iter_mut().zip(eps.iter()).take(n) {
        let d = usize::from(e.input);
        *o = Ep { ep: *e, index: seen[d] };
        seen[d] += 1;
    }
    (out, n)
}

/// The GUID part of an endpoint's id: gala's, the stream's id last.
fn endpoint_guid(id: u32) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    let _ = core::fmt::write(
        &mut s,
        format_args!("{{9a1a5000-0000-4000-8000-0000000000{:02x}}}", id & 0xff),
    );
    s
}

/// An endpoint's id string, in Windows' form: `{0.0.<flow>.00000000}.`
/// and a GUID.
fn device_id(e: &Ep) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    let _ = core::fmt::write(
        &mut s,
        format_args!("{{0.0.{}.00000000}}.{}", u32::from(e.ep.input), endpoint_guid(e.ep.id)),
    );
    s
}

fn friendly(e: &Ep) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    let what = if e.ep.input { "Microphone" } else { "Speakers" };
    let _ = if e.index == 0 {
        core::fmt::write(&mut s, format_args!("{what} (Virtio Sound)"))
    } else {
        core::fmt::write(&mut s, format_args!("{what} {} (Virtio Sound)", e.index + 1))
    };
    s
}

// ---- The class object ----

extern "system" fn factory_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let Some(iid) = iid_at(riid) else { return E_POINTER };
    if iid == IID_IUNKNOWN || iid == IID_ICLASSFACTORY {
        put(out, this);
        S_OK
    } else {
        record_iid("QI? MMDeviceEnumerator class object", &iid);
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
        return CLASS_E_NOAGGREGATION;
    }
    enum_query((&raw const ENUMERATOR).cast_mut().cast(), riid, out)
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

/// DllGetClassObject: MMDeviceEnumerator's class object; another class
/// is recorded, CLASS_E_CLASSNOTAVAILABLE.
#[unsafe(no_mangle)]
pub extern "system" fn DllGetClassObject(
    clsid: *const Guid,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let Some(c) = iid_at(clsid) else { return E_POINTER };
    if c != CLSID_MMDEVICEENUMERATOR {
        record(b"DllGetClassObject(class)", LEDGER_UNSUPPORTED, data1(&c));
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    factory_query((&raw const FACTORY).cast_mut().cast(), riid, out)
}

// ---- The enumerator: one for the process, as Windows' is ----

#[repr(C)]
struct Enumerator {
    vtable: *const VTable<8>,
    refs: AtomicU32,
}
// SAFETY: a pointer to a static vtable and an atomic.
unsafe impl Sync for Enumerator {}

static ENUMERATOR: Enumerator = Enumerator { vtable: &ENUM_VTABLE, refs: AtomicU32::new(0) };

/// The notification clients registered (a client registered twice is
/// here twice).
static NOTIFY: [AtomicUsize; 32] = [const { AtomicUsize::new(0) }; 32];

static ENUM_VTABLE: VTable<8> = VTable([
    enum_query as *const (),
    enum_add_ref as *const (),
    enum_release as *const (),
    enum_endpoints as *const (),
    enum_default as *const (),
    enum_get_device as *const (),
    enum_register as *const (),
    enum_unregister as *const (),
]);

extern "system" fn enum_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let Some(iid) = iid_at(riid) else { return E_POINTER };
    if iid == IID_IUNKNOWN || iid == IID_IMMDEVICEENUMERATOR {
        enum_add_ref(this);
        put(out, this);
        return S_OK;
    }
    record_iid("QI? MMDeviceEnumerator", &iid);
    E_NOINTERFACE
}

extern "system" fn enum_add_ref(_this: *mut c_void) -> u32 {
    ENUMERATOR.refs.fetch_add(1, Ordering::Relaxed) + 1
}

/// The object is static: it outlives its last reference.
extern "system" fn enum_release(_this: *mut c_void) -> u32 {
    ENUMERATOR.refs.fetch_sub(1, Ordering::Relaxed).saturating_sub(1)
}

/// Whether endpoint `e` is in data flow `flow` (eAll: every one).
fn in_flow(e: &Ep, flow: u32) -> bool {
    flow == E_ALL || (flow == E_CAPTURE) == e.ep.input
}

extern "system" fn enum_endpoints(
    _this: *mut c_void,
    flow: u32,
    mask: u32,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    if flow > E_ALL || mask & !DEVICE_STATEMASK_ALL != 0 {
        return E_INVALIDARG;
    }
    let (eps, n) = all_endpoints();
    let mut c = Collection {
        vtable: &COLLECTION_VTABLE,
        refs: AtomicU32::new(1),
        eps: [Ep::default(); 16],
        count: 0,
    };
    // Every endpoint gala has is active.
    if mask & DEVICE_STATE_ACTIVE != 0 {
        for e in eps.iter().take(n).filter(|e| in_flow(e, flow)) {
            c.eps[c.count] = *e;
            c.count += 1;
        }
    }
    let Some(p) = try_box(c) else { return E_OUTOFMEMORY };
    put(out, p.cast());
    S_OK
}

extern "system" fn enum_default(
    _this: *mut c_void,
    flow: u32,
    role: u32,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    if flow > E_CAPTURE || role >= ROLE_COUNT {
        return E_INVALIDARG;
    }
    let (eps, n) = all_endpoints();
    match eps.iter().take(n).find(|e| in_flow(e, flow)) {
        Some(e) => new_device(*e, out),
        None => E_NOTFOUND,
    }
}

/// Reads a NUL-terminated UTF-16 string (at most 256 units).
fn wide_at(p: *const u16) -> ([u16; 256], usize) {
    let mut b = [0u16; 256];
    let mut n = 0;
    while n < b.len() {
        // SAFETY: the caller's string, read up to its NUL.
        let c = unsafe { *p.add(n) };
        if c == 0 {
            break;
        }
        b[n] = c;
        n += 1;
    }
    (b, n)
}

extern "system" fn enum_get_device(
    _this: *mut c_void,
    id: *const u16,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() || id.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let (b, n) = wide_at(id);
    let (eps, count) = all_endpoints();
    for e in eps.iter().take(count) {
        let want = device_id(e);
        if want.encode_utf16().eq(b[..n].iter().copied()) {
            return new_device(*e, out);
        }
    }
    // An id of the endpoints' form that names none of them is not
    // found; anything else is not an endpoint's id at all.
    let prefix = "{0.0.";
    if n > prefix.len() && prefix.encode_utf16().eq(b[..prefix.len()].iter().copied()) {
        E_NOTFOUND
    } else {
        E_INVALIDARG
    }
}

extern "system" fn enum_register(_this: *mut c_void, client: *mut c_void) -> HResult {
    if client.is_null() {
        return E_POINTER;
    }
    for slot in &NOTIFY {
        if slot.compare_exchange(0, client as usize, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            record(
                b"RegisterEndpointNotificationCallback(no device changes are ever reported)",
                LEDGER_UNSUPPORTED,
                0,
            );
            return S_OK;
        }
    }
    record(b"RegisterEndpointNotificationCallback(table full)", LEDGER_OTHER, 0);
    E_OUTOFMEMORY
}

extern "system" fn enum_unregister(_this: *mut c_void, client: *mut c_void) -> HResult {
    if client.is_null() {
        return E_POINTER;
    }
    for slot in &NOTIFY {
        if slot.compare_exchange(client as usize, 0, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            return S_OK;
        }
    }
    E_NOTFOUND
}

// ---- The device collection ----

#[repr(C)]
struct Collection {
    vtable: *const VTable<5>,
    refs: AtomicU32,
    eps: [Ep; 16],
    count: usize,
}

static COLLECTION_VTABLE: VTable<5> = VTable([
    coll_query as *const (),
    coll_add_ref as *const (),
    coll_release as *const (),
    coll_count as *const (),
    coll_item as *const (),
]);

extern "system" fn coll_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let Some(iid) = iid_at(riid) else { return E_POINTER };
    if iid == IID_IUNKNOWN || iid == IID_IMMDEVICECOLLECTION {
        coll_add_ref(this);
        put(out, this);
        return S_OK;
    }
    if iid != IID_IMMDEVICEENUMERATOR {
        record_iid("QI? IMMDeviceCollection", &iid);
    }
    E_NOINTERFACE
}

extern "system" fn coll_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live collection.
    unsafe { &*this.cast::<Collection>() }.refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn coll_release(this: *mut c_void) -> u32 {
    let c = this.cast::<Collection>();
    // SAFETY: a live collection.
    let left = unsafe { (*c).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: the last reference, from `try_box`.
        unsafe { free_box(c) };
    }
    left
}

extern "system" fn coll_count(this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: a live collection.
    put(out, unsafe { &*this.cast::<Collection>() }.count as u32);
    S_OK
}

extern "system" fn coll_item(this: *mut c_void, i: u32, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    // SAFETY: a live collection.
    let c = unsafe { &*this.cast::<Collection>() };
    if i as usize >= c.count {
        return E_INVALIDARG;
    }
    new_device(c.eps[i as usize], out)
}

// ---- The device (IMMDevice, IMMEndpoint at the second word) ----

#[repr(C)]
struct Device {
    vtable: *const VTable<7>,
    endpoint_vtable: *const VTable<4>,
    refs: AtomicU32,
    e: Ep,
}

static DEVICE_VTABLE: VTable<7> = VTable([
    dev_query as *const (),
    dev_add_ref as *const (),
    dev_release as *const (),
    dev_activate as *const (),
    dev_open_store as *const (),
    dev_get_id as *const (),
    dev_get_state as *const (),
]);

static ENDPOINT_VTABLE: VTable<4> = VTable([
    ept_query as *const (),
    ept_add_ref as *const (),
    ept_release as *const (),
    ept_flow as *const (),
]);

fn new_device(e: Ep, out: *mut *mut c_void) -> HResult {
    let Some(p) = try_box(Device {
        vtable: &DEVICE_VTABLE,
        endpoint_vtable: &ENDPOINT_VTABLE,
        refs: AtomicU32::new(1),
        e,
    }) else {
        return E_OUTOFMEMORY;
    };
    put(out, p.cast());
    S_OK
}

/// The device an IMMEndpoint pointer (its second word) belongs to.
fn device_of_endpoint(this: *mut c_void) -> *mut c_void {
    this.cast::<*const ()>().wrapping_sub(1).cast()
}

extern "system" fn dev_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let Some(iid) = iid_at(riid) else { return E_POINTER };
    if iid == IID_IUNKNOWN || iid == IID_IMMDEVICE {
        dev_add_ref(this);
        put(out, this);
        return S_OK;
    }
    if iid == IID_IMMENDPOINT {
        dev_add_ref(this);
        put(out, this.cast::<*const ()>().wrapping_add(1).cast());
        return S_OK;
    }
    record_iid("QI? IMMDevice", &iid);
    E_NOINTERFACE
}

extern "system" fn dev_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live device.
    unsafe { &*this.cast::<Device>() }.refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn dev_release(this: *mut c_void) -> u32 {
    let d = this.cast::<Device>();
    // SAFETY: a live device.
    let left = unsafe { (*d).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: the last reference, from `try_box`.
        unsafe { free_box(d) };
    }
    left
}

extern "system" fn ept_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    dev_query(device_of_endpoint(this), riid, out)
}
extern "system" fn ept_add_ref(this: *mut c_void) -> u32 {
    dev_add_ref(device_of_endpoint(this))
}
extern "system" fn ept_release(this: *mut c_void) -> u32 {
    dev_release(device_of_endpoint(this))
}
extern "system" fn ept_flow(this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: a live device.
    let d = unsafe { &*device_of_endpoint(this).cast::<Device>() };
    put(out, if d.e.ep.input { E_CAPTURE } else { E_RENDER });
    S_OK
}

extern "system" fn dev_activate(
    this: *mut c_void,
    riid: *const Guid,
    _clsctx: u32,
    _params: *mut c_void,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let Some(iid) = iid_at(riid) else { return E_POINTER };
    // SAFETY: a live device.
    let d = unsafe { &*this.cast::<Device>() };
    if iid == IID_IAUDIOCLIENT || iid == IID_IAUDIOCLIENT2 || iid == IID_IAUDIOCLIENT3 {
        // SAFETY: audioses' entry point, its output the caller's.
        return unsafe { GalaAudioClientCreate(d.e.ep.id, u32::from(d.e.ep.input), riid, out) };
    }
    // IAudioEndpointVolume, IAudioSessionManager(2), IDeviceTopology,
    // IAudioMeterInformation and the rest: not served yet.
    record_iid("Activate? IMMDevice", &iid);
    E_NOINTERFACE
}

extern "system" fn dev_open_store(
    this: *mut c_void,
    access: u32,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    if access > STGM_READWRITE {
        return E_INVALIDARG;
    }
    // SAFETY: a live device.
    let d = unsafe { &*this.cast::<Device>() };
    let Some(p) = try_box(Store { vtable: &STORE_VTABLE, refs: AtomicU32::new(1), e: d.e }) else {
        return E_OUTOFMEMORY;
    };
    put(out, p.cast());
    S_OK
}

extern "system" fn dev_get_id(this: *mut c_void, out: *mut *mut u16) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: a live device.
    let d = unsafe { &*this.cast::<Device>() };
    let p = task_wide(&device_id(&d.e));
    put(out, p);
    if p.is_null() { E_OUTOFMEMORY } else { S_OK }
}

extern "system" fn dev_get_state(_this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, DEVICE_STATE_ACTIVE);
    S_OK
}

// ---- The property store ----

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct PropertyKey {
    fmtid: Guid,
    pid: u32,
}

#[repr(C)]
struct PropVariant {
    vt: u16,
    reserved: [u16; 3],
    value: [usize; 2],
}

const DEVICE_KEYS: Guid =
    guid(0xa45c_254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0]);
const INTERFACE_KEYS: Guid =
    guid(0x026e_516e, 0xb814, 0x414b, [0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22]);
const ENDPOINT_KEYS: Guid =
    guid(0x1da5_d803, 0xd492, 0x4edd, [0x8c, 0x23, 0xe0, 0xc0, 0xff, 0xee, 0x7f, 0x0e]);
const ENGINE_KEYS: Guid =
    guid(0xf19f_064d, 0x082c, 0x4e27, [0xbc, 0x73, 0x68, 0x82, 0xa1, 0xbb, 0x8e, 0x4c]);

/// The keys the store answers, in GetAt's order.
const KEYS: [PropertyKey; 7] = [
    // PKEY_Device_FriendlyName, PKEY_Device_DeviceDesc.
    PropertyKey { fmtid: DEVICE_KEYS, pid: 14 },
    PropertyKey { fmtid: DEVICE_KEYS, pid: 2 },
    // PKEY_DeviceInterface_FriendlyName.
    PropertyKey { fmtid: INTERFACE_KEYS, pid: 2 },
    // PKEY_AudioEndpoint_FormFactor, _PhysicalSpeakers, _GUID.
    PropertyKey { fmtid: ENDPOINT_KEYS, pid: 0 },
    PropertyKey { fmtid: ENDPOINT_KEYS, pid: 3 },
    PropertyKey { fmtid: ENDPOINT_KEYS, pid: 4 },
    // PKEY_AudioEngine_DeviceFormat.
    PropertyKey { fmtid: ENGINE_KEYS, pid: 0 },
];

#[repr(C)]
struct Store {
    vtable: *const VTable<8>,
    refs: AtomicU32,
    e: Ep,
}

static STORE_VTABLE: VTable<8> = VTable([
    store_query as *const (),
    store_add_ref as *const (),
    store_release as *const (),
    store_count as *const (),
    store_at as *const (),
    store_get as *const (),
    store_set as *const (),
    store_commit as *const (),
]);

extern "system" fn store_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let Some(iid) = iid_at(riid) else { return E_POINTER };
    if iid == IID_IUNKNOWN || iid == IID_IPROPERTYSTORE {
        store_add_ref(this);
        put(out, this);
        return S_OK;
    }
    record_iid("QI? IPropertyStore", &iid);
    E_NOINTERFACE
}

extern "system" fn store_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live store.
    unsafe { &*this.cast::<Store>() }.refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn store_release(this: *mut c_void) -> u32 {
    let s = this.cast::<Store>();
    // SAFETY: a live store.
    let left = unsafe { (*s).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: the last reference, from `try_box`.
        unsafe { free_box(s) };
    }
    left
}

extern "system" fn store_count(_this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, KEYS.len() as u32);
    S_OK
}

extern "system" fn store_at(_this: *mut c_void, i: u32, out: *mut PropertyKey) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    match KEYS.get(i as usize) {
        Some(k) => {
            put(out, *k);
            S_OK
        }
        None => E_INVALIDARG,
    }
}

/// The engine's device format: the device's own samples (PCM, or float)
/// at the mix's rate and channels, as a WAVEFORMATEXTENSIBLE.
fn device_format(e: &Ep) -> Option<[u8; 40]> {
    let m = mix_format(e.ep.id).ok()?;
    let mut b = gala_audio::mix_format_bytes(m.rate, m.channels);
    if !m.device_float {
        let block = m.channels * (m.device_bits / 8).max(1);
        b[8..12].copy_from_slice(&(m.rate * u32::from(block)).to_le_bytes());
        b[12..14].copy_from_slice(&block.to_le_bytes());
        b[14..16].copy_from_slice(&(block / m.channels * 8).to_le_bytes());
        b[18..20].copy_from_slice(&m.device_bits.to_le_bytes());
        b[24..40].copy_from_slice(&gala_audio::SUBTYPE_PCM);
    }
    Some(b)
}

extern "system" fn store_get(
    this: *mut c_void,
    key: *const PropertyKey,
    pv: *mut PropVariant,
) -> HResult {
    if key.is_null() || pv.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's key and variant.
    let (key, pv) = unsafe { (*key, &mut *pv) };
    // SAFETY: a live store.
    let e = unsafe { &*this.cast::<Store>() }.e;
    *pv = PropVariant { vt: VT_EMPTY, reserved: [0; 3], value: [0; 2] };
    let wide = |pv: &mut PropVariant, s: &str| {
        let p = task_wide(s);
        if p.is_null() {
            return E_OUTOFMEMORY;
        }
        pv.vt = VT_LPWSTR;
        pv.value[0] = p as usize;
        S_OK
    };
    let mut channels = 2u16;
    if let Ok(m) = mix_format(e.ep.id) {
        channels = m.channels;
    }
    match KEYS.iter().position(|k| *k == key) {
        Some(0) => wide(pv, &friendly(&e)),
        Some(1) => wide(pv, if e.ep.input { "Microphone" } else { "Speakers" }),
        Some(2) => wide(pv, "Virtio Sound"),
        Some(3) => {
            // EndpointFormFactor: Speakers 1, Microphone 4.
            pv.vt = VT_UI4;
            pv.value[0] = if e.ep.input { 4 } else { 1 };
            S_OK
        }
        Some(4) => {
            pv.vt = VT_UI4;
            pv.value[0] = gala_audio::channel_mask(channels) as usize;
            S_OK
        }
        Some(5) => wide(pv, &endpoint_guid(e.ep.id)),
        Some(6) => {
            let Some(f) = device_format(&e) else {
                // No format the mixer can run: an empty value, as for a
                // key the store does not have.
                return S_OK;
            };
            let p = task_copy(&f);
            if p.is_null() {
                return E_OUTOFMEMORY;
            }
            pv.vt = VT_BLOB;
            pv.value[0] = f.len();
            pv.value[1] = p as usize;
            S_OK
        }
        // A key the store does not have: an empty value (Windows' answer).
        _ => S_OK,
    }
}

extern "system" fn store_set(
    _this: *mut c_void,
    key: *const PropertyKey,
    _pv: *const PropVariant,
) -> HResult {
    if key.is_null() {
        return E_POINTER;
    }
    // Endpoint properties are the system's: gala keeps none a program set.
    record(b"IPropertyStore::SetValue(endpoint properties are read-only)", LEDGER_UNSUPPORTED, 0);
    STG_E_ACCESSDENIED
}

extern "system" fn store_commit(_this: *mut c_void) -> HResult {
    S_OK
}
