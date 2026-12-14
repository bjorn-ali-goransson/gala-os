//! The object NetworkListManager serves: the three questions about
//! gala's network, the interfaces it comes back on, and the enumerators
//! a program walks.
//!
//! INetworkListManager is the object's own identity -- it, IUnknown and
//! IDispatch come back on the object's own pointer, as a dual
//! interface's do, and `netprofm_test` checks that Windows' object does
//! the same. INetworkCostManager, which Windows' object also answers
//! for, comes back on a tear-off of its own holding one counted
//! reference on the object, so the object outlives it; the tear-off's
//! QueryInterface asks the object, so one object has one IUnknown.
//!
//! The questions answer out of `net`. What a network or a connection
//! *is* -- its name, its category, when it was connected -- gala has
//! nothing to say about yet: it has no named network of its own, only a
//! card. So the enumerators are empty and every lookup by id fails the
//! way Windows' fails for an id it does not know (E_UNEXPECTED for a
//! network, S_FALSE for a connection), each with a row naming what was
//! wanted. A program that needs a network described will be visible in
//! a log as the rows it left, which is the point.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use crate::{
    DISP_E_MEMBERNOTFOUND, DISP_E_UNKNOWNNAME, E_NOINTERFACE, E_OUTOFMEMORY, E_POINTER,
    E_UNEXPECTED, Guid, GuidValue, HResult, IID_IUNKNOWN, LEDGER_OTHER, LEDGER_REACHED,
    LEDGER_UNSUPPORTED, S_FALSE, S_OK, TYPE_E_ELEMENTNOTFOUND, VTable, guid, net, not_implemented,
    put, record, record_iid, try_box,
};

const IID_INETWORKLISTMANAGER: Guid =
    guid(0xdcb0_0000, 0x570f, 0x4a9b, [0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b]);
const IID_INETWORKCOSTMANAGER: Guid =
    guid(0xdcb0_0008, 0x570f, 0x4a9b, [0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b]);
const IID_IENUMNETWORKS: Guid =
    guid(0xdcb0_0003, 0x570f, 0x4a9b, [0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b]);
const IID_IENUMNETWORKCONNECTIONS: Guid =
    guid(0xdcb0_0006, 0x570f, 0x4a9b, [0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b]);
const IID_IDISPATCH: Guid = guid(0x0002_0400, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);

/// VARIANT_TRUE and VARIANT_FALSE, which are not 1 and 0.
const VARIANT_TRUE: i16 = -1;
const VARIANT_FALSE: i16 = 0;

/// The object. Its first word is the INetworkListManager vtable, which
/// is the pointer a program holding IUnknown or IDispatch has too.
#[repr(C)]
pub struct Object {
    vtable: *const VTable<14>,
    refs: AtomicU32,
}

/// An interface that is not the object's own identity: its vtable, its
/// own references, and the object it belongs to.
#[repr(C)]
struct TearOff {
    vtable: *const VTable<6>,
    refs: AtomicU32,
    owner: *mut Object,
}

/// An enumerator over nothing, which is what gala has to enumerate. The
/// flag is only for the rows it leaves, so a log says which of the two a
/// program walked.
#[repr(C)]
struct Enumerator {
    vtable: *const VTable<12>,
    refs: AtomicU32,
    connections: bool,
}

// ---- The counted references ----

extern "system" fn object_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live object.
    let object = unsafe { &*this.cast::<Object>() };
    object.refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn object_release(this: *mut c_void) -> u32 {
    let object = this.cast::<Object>();
    // SAFETY: a live object. The release orders everything this thread
    // did to the object before the last reference goes.
    let left = unsafe { (*object).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        // Against the releases of the other threads that held it.
        fence(Ordering::Acquire);
        // SAFETY: the last reference is gone, the object came from
        // `try_box` and nothing reaches it after this.
        unsafe { crate::free_box(object) };
    }
    left
}

extern "system" fn tear_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    // Every interface of this object is asked of the object itself, so
    // that one object has one IUnknown.
    // SAFETY: a live tear-off this DLL made.
    let owner = unsafe { (*this.cast::<TearOff>()).owner };
    object_query(owner.cast(), riid, out)
}

extern "system" fn tear_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live tear-off.
    let tear_off = unsafe { &*this.cast::<TearOff>() };
    tear_off.refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn tear_release(this: *mut c_void) -> u32 {
    let tear_off = this.cast::<TearOff>();
    // SAFETY: a live tear-off.
    let left = unsafe { (*tear_off).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: the last reference to this tear-off.
        let owner = unsafe { (*tear_off).owner };
        // SAFETY: from `try_box`, and nothing reaches it after this.
        unsafe { crate::free_box(tear_off) };
        // The reference the tear-off held on the object goes with it.
        object_release(owner.cast());
    }
    left
}

extern "system" fn enum_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live enumerator.
    let e = unsafe { &*this.cast::<Enumerator>() };
    e.refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn enum_release(this: *mut c_void) -> u32 {
    let e = this.cast::<Enumerator>();
    // SAFETY: a live enumerator.
    let left = unsafe { (*e).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: the last reference, from `try_box`.
        unsafe { crate::free_box(e) };
    }
    left
}

// ---- QueryInterface ----

extern "system" fn object_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() || riid.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    // SAFETY: the caller's IID.
    let iid = unsafe { *riid };
    if iid == IID_IUNKNOWN || iid == IID_INETWORKLISTMANAGER || iid == IID_IDISPATCH {
        object_add_ref(this);
        put(out, this);
        return S_OK;
    }
    if iid == IID_INETWORKCOSTMANAGER {
        let Some(tear_off) = try_box(TearOff {
            vtable: &COST_VTABLE,
            refs: AtomicU32::new(1),
            owner: this.cast::<Object>(),
        }) else {
            record(b"INetworkCostManager(out of memory)", LEDGER_OTHER, 0);
            return E_OUTOFMEMORY;
        };
        // The tear-off's own reference on the object.
        object_add_ref(this);
        put(out, tear_off.cast::<c_void>());
        return S_OK;
    }
    record_iid("QI? NetworkListManager", &iid);
    E_NOINTERFACE
}

extern "system" fn enum_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() || riid.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    // SAFETY: the caller's IID.
    let iid = unsafe { *riid };
    // SAFETY: a live enumerator this DLL made.
    let connections = unsafe { (*this.cast::<Enumerator>()).connections };
    let own = if connections { IID_IENUMNETWORKCONNECTIONS } else { IID_IENUMNETWORKS };
    if iid == IID_IUNKNOWN || iid == IID_IDISPATCH || iid == own {
        enum_add_ref(this);
        put(out, this);
        return S_OK;
    }
    record_iid(if connections { "QI? IEnumNetworkConnections" } else { "QI? IEnumNetworks" }, &iid);
    E_NOINTERFACE
}

// ---- IDispatch, which gala has no type library for ----

/// GetTypeInfoCount. Windows' object carries a type library and answers
/// 1; gala has none, and 0 is what IDispatch's own contract says that
/// means. The row says a program asked, because one that goes on to
/// Invoke needs the library (ROADMAP OF).
extern "system" fn type_info_count(_this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, 0);
    record(b"IDispatch::GetTypeInfoCount(no type library)", LEDGER_UNSUPPORTED, 0);
    S_OK
}

extern "system" fn get_type_info(
    _this: *mut c_void,
    _which: u32,
    _lcid: u32,
    out: *mut *mut c_void,
) -> HResult {
    put(out, ptr::null_mut());
    record(b"IDispatch::GetTypeInfo(no type library)", LEDGER_UNSUPPORTED, 0);
    TYPE_E_ELEMENTNOTFOUND
}

extern "system" fn get_ids_of_names(
    _this: *mut c_void,
    _riid: *const Guid,
    _names: *const *const u16,
    count: u32,
    _lcid: u32,
    _ids: *mut i32,
) -> HResult {
    record(b"IDispatch::GetIDsOfNames(no type library)", LEDGER_UNSUPPORTED, u64::from(count));
    DISP_E_UNKNOWNNAME
}

#[allow(clippy::too_many_arguments)]
extern "system" fn invoke(
    _this: *mut c_void,
    id: i32,
    _riid: *const Guid,
    _lcid: u32,
    _flags: u16,
    _args: *mut c_void,
    _result: *mut c_void,
    _except: *mut c_void,
    _arg_error: *mut u32,
) -> HResult {
    record(b"IDispatch::Invoke(no type library)", LEDGER_UNSUPPORTED, id as u32 as u64);
    DISP_E_MEMBERNOTFOUND
}

// ---- The three questions ----

extern "system" fn is_connected_to_internet(_this: *mut c_void, out: *mut i16) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let state = net::state();
    put(out, if state.internet { VARIANT_TRUE } else { VARIANT_FALSE });
    S_OK
}

extern "system" fn is_connected(_this: *mut c_void, out: *mut i16) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let state = net::state();
    put(out, if state.connectivity() != 0 { VARIANT_TRUE } else { VARIANT_FALSE });
    S_OK
}

extern "system" fn get_connectivity(_this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, net::state().connectivity());
    S_OK
}

// ---- The enumerators and the lookups ----

/// A new enumerator, over nothing.
fn new_enumerator(connections: bool, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let Some(e) = try_box(Enumerator {
        vtable: if connections { &CONNECTIONS_VTABLE } else { &NETWORKS_VTABLE },
        refs: AtomicU32::new(1),
        connections,
    }) else {
        record(b"an enumerator(out of memory)", LEDGER_OTHER, 0);
        return E_OUTOFMEMORY;
    };
    put(out, e.cast::<c_void>());
    S_OK
}

extern "system" fn get_networks(_this: *mut c_void, flags: u32, out: *mut *mut c_void) -> HResult {
    record(
        b"INetworkListManager::GetNetworks(gala has no network to describe)",
        LEDGER_UNSUPPORTED,
        u64::from(flags),
    );
    new_enumerator(false, out)
}

extern "system" fn get_network_connections(_this: *mut c_void, out: *mut *mut c_void) -> HResult {
    record(
        b"INetworkListManager::GetNetworkConnections(gala has no network to describe)",
        LEDGER_UNSUPPORTED,
        0,
    );
    new_enumerator(true, out)
}

/// GetNetwork: the id is one gala does not know, every time, and
/// Windows' answer for one it does not know is E_UNEXPECTED. The row
/// carries the whole id, because a program that asks for a network by
/// id was told it by something.
extern "system" fn get_network(
    _this: *mut c_void,
    id: GuidValue,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    record_iid("GetNetwork? no network of that id", &id.0);
    E_UNEXPECTED
}

/// GetNetworkConnection: as above, but Windows says S_FALSE for a
/// connection it does not know, not an error.
extern "system" fn get_network_connection(
    _this: *mut c_void,
    id: GuidValue,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    record_iid("GetNetworkConnection? no connection of that id", &id.0);
    S_FALSE
}

// ---- IEnumNetworks and IEnumNetworkConnections ----

extern "system" fn enum_new_enum(_this: *mut c_void, out: *mut *mut c_void) -> HResult {
    put(out, ptr::null_mut());
    not_implemented(b"IEnumNetworks::get__NewEnum")
}

/// Next: nothing to hand out, so S_FALSE with the caller's pointers left
/// as Windows leaves them when an enumerator runs out -- the count zero
/// and the item NULL.
extern "system" fn enum_next(
    this: *mut c_void,
    count: u32,
    items: *mut *mut c_void,
    fetched: *mut u32,
) -> HResult {
    // SAFETY: a live enumerator this DLL made.
    let connections = unsafe { (*this.cast::<Enumerator>()).connections };
    record(
        if connections {
            b"IEnumNetworkConnections::Next(nothing to enumerate)".as_slice()
        } else {
            b"IEnumNetworks::Next(nothing to enumerate)".as_slice()
        },
        LEDGER_UNSUPPORTED,
        u64::from(count),
    );
    if !items.is_null() && count > 0 {
        put(items, ptr::null_mut());
    }
    put(fetched, 0);
    S_FALSE
}

/// Skip: there is nothing to skip, so asking for any is S_FALSE and
/// asking for none is S_OK, as Windows' enumerator answers at its end.
extern "system" fn enum_skip(_this: *mut c_void, count: u32) -> HResult {
    if count == 0 { S_OK } else { S_FALSE }
}

extern "system" fn enum_reset(_this: *mut c_void) -> HResult {
    S_OK
}

extern "system" fn enum_clone(this: *mut c_void, out: *mut *mut c_void) -> HResult {
    // SAFETY: a live enumerator this DLL made.
    let connections = unsafe { (*this.cast::<Enumerator>()).connections };
    new_enumerator(connections, out)
}

// ---- INetworkCostManager, which gala does not answer ----

extern "system" fn get_cost(
    _this: *mut c_void,
    out: *mut u32,
    _destination: *mut c_void,
) -> HResult {
    put(out, 0);
    not_implemented(b"INetworkCostManager::GetCost")
}

extern "system" fn get_data_plan_status(
    _this: *mut c_void,
    _status: *mut c_void,
    _destination: *mut c_void,
) -> HResult {
    not_implemented(b"INetworkCostManager::GetDataPlanStatus")
}

extern "system" fn set_destination_addresses(
    _this: *mut c_void,
    count: u32,
    _addresses: *mut c_void,
    _append: i16,
) -> HResult {
    record(
        b"INetworkCostManager::SetDestinationAddresses",
        crate::LEDGER_NOT_IMPLEMENTED,
        u64::from(count),
    );
    crate::E_NOTIMPL
}

// ---- The vtables ----

/// INetworkListManager: IUnknown, IDispatch, and its own seven.
static OBJECT_VTABLE: VTable<14> = VTable([
    object_query as *const (),
    object_add_ref as *const (),
    object_release as *const (),
    type_info_count as *const (),
    get_type_info as *const (),
    get_ids_of_names as *const (),
    invoke as *const (),
    get_networks as *const (),
    get_network as *const (),
    get_network_connections as *const (),
    get_network_connection as *const (),
    is_connected_to_internet as *const (),
    is_connected as *const (),
    get_connectivity as *const (),
]);

/// INetworkCostManager: IUnknown and its own three (no IDispatch).
static COST_VTABLE: VTable<6> = VTable([
    tear_query as *const (),
    tear_add_ref as *const (),
    tear_release as *const (),
    get_cost as *const (),
    get_data_plan_status as *const (),
    set_destination_addresses as *const (),
]);

/// IEnumNetworks: IUnknown, IDispatch, get__NewEnum and the four an
/// enumerator has. IEnumNetworkConnections has the same shape, and the
/// two differ only in the IID they answer for and the rows they leave.
static NETWORKS_VTABLE: VTable<12> = VTable([
    enum_query as *const (),
    enum_add_ref as *const (),
    enum_release as *const (),
    type_info_count as *const (),
    get_type_info as *const (),
    get_ids_of_names as *const (),
    invoke as *const (),
    enum_new_enum as *const (),
    enum_next as *const (),
    enum_skip as *const (),
    enum_reset as *const (),
    enum_clone as *const (),
]);
static CONNECTIONS_VTABLE: VTable<12> = VTable([
    enum_query as *const (),
    enum_add_ref as *const (),
    enum_release as *const (),
    type_info_count as *const (),
    get_type_info as *const (),
    get_ids_of_names as *const (),
    invoke as *const (),
    enum_new_enum as *const (),
    enum_next as *const (),
    enum_skip as *const (),
    enum_reset as *const (),
    enum_clone as *const (),
]);

/// A new object, asked for the interface the caller wants (ole32's
/// CoCreateInstance, through the class object's CreateInstance). Each
/// creation is an object of its own, as Windows' class object makes one:
/// two creations are never the same pointer.
pub fn new_object(riid: *const Guid, out: *mut *mut c_void) -> HResult {
    if riid.is_null() {
        return E_POINTER;
    }
    let Some(object) = try_box(Object { vtable: &OBJECT_VTABLE, refs: AtomicU32::new(1) }) else {
        record(b"NetworkListManager(out of memory)", LEDGER_OTHER, 0);
        return E_OUTOFMEMORY;
    };
    record(b"NetworkListManager(created)", LEDGER_REACHED, 0);
    let hr = object_query(object.cast::<c_void>(), riid, out);
    // The creation's own reference: what the caller holds now is the
    // interface it asked for, and a refused interface frees the object.
    object_release(object.cast::<c_void>());
    hr
}
