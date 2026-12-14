//! The locator CLSID_WbemLocator serves, and the one question a program
//! asks it: ConnectServer, for the namespace it wants an IWbemServices
//! over.
//!
//! gala has no CIM repository -- no classes, no instances, no providers
//! -- so there is no namespace to connect to, and every ConnectServer is
//! the answer Windows gives for a namespace that is not there
//! (WBEM_E_INVALID_NAMESPACE), with a row naming what was asked for. The
//! row is the point: a program that needs something out of WMI says so
//! in the namespace it names, and the next step is visible in a log
//! rather than guessed at.
//!
//! What Windows does not check it still does not fault on here: a NULL
//! interface output faults in Windows' locator and its factory, and gala
//! answers E_POINTER, which no program that works on Windows can tell
//! apart (`wbemprox_test`).

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use alloc::string::String;

use crate::{
    E_NOINTERFACE, E_OUTOFMEMORY, E_POINTER, Guid, HResult, IID_IUNKNOWN, LEDGER_OTHER,
    LEDGER_UNSUPPORTED, S_OK, VTable, guid, put, record, record_iid, try_box,
};

/// IWbemLocator (wbemcli.h).
const IID_IWBEMLOCATOR: Guid =
    guid(0xdc12_a687, 0x737f, 0x11cf, [0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24]);

/// WBEM_E_INVALID_PARAMETER and WBEM_E_INVALID_NAMESPACE (wbemcli.h).
const WBEM_E_INVALID_PARAMETER: HResult = 0x8004_1008u32 as i32;
const WBEM_E_INVALID_NAMESPACE: HResult = 0x8004_100Eu32 as i32;

/// The locator. Its first word is the IWbemLocator vtable, which is also
/// what a program holding IUnknown has.
#[repr(C)]
pub struct Locator {
    vtable: *const VTable<4>,
    refs: AtomicU32,
}

extern "system" fn locator_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live locator.
    let locator = unsafe { &*this.cast::<Locator>() };
    locator.refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn locator_release(this: *mut c_void) -> u32 {
    let locator = this.cast::<Locator>();
    // SAFETY: a live locator. The release orders everything this thread
    // did to it before the last reference goes.
    let left = unsafe { (*locator).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        // Against the releases of the other threads that held it.
        fence(Ordering::Acquire);
        // SAFETY: the last reference is gone, it came from `try_box`,
        // and nothing reaches it after this.
        unsafe { crate::free_box(locator) };
    }
    left
}

extern "system" fn locator_query(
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
    if iid == IID_IUNKNOWN || iid == IID_IWBEMLOCATOR {
        locator_add_ref(this);
        put(out, this);
        return S_OK;
    }
    record_iid("QI? IWbemLocator", &iid);
    E_NOINTERFACE
}

/// The namespace a program asked for, as a row: at most 64 of its
/// characters, the ones that are plain ASCII.
fn say_namespace(path: *const u16) {
    let mut name = String::from("ConnectServer? no namespace ");
    // SAFETY: a BSTR the caller gave us: NUL-terminated, and we stop at
    // 64 characters whatever it holds.
    let mut at = path;
    for _ in 0..64 {
        // SAFETY: as above.
        let unit = unsafe { *at };
        if unit == 0 {
            break;
        }
        name.push(match u8::try_from(unit) {
            Ok(b @ 0x20..=0x7e) => char::from(b),
            _ => '?',
        });
        // SAFETY: the string is NUL-terminated, so this stays inside it.
        at = unsafe { at.add(1) };
    }
    record(name.as_bytes(), LEDGER_UNSUPPORTED, 0);
}

/// ConnectServer(strNetworkResource, strUser, strPassword, strLocale,
/// lSecurityFlags, strAuthority, pCtx, ppNamespace). gala has no
/// repository, so every namespace is one that is not there.
#[allow(clippy::too_many_arguments)]
extern "system" fn connect_server(
    _this: *mut c_void,
    path: *const u16,
    _user: *const u16,
    _password: *const u16,
    _locale: *const u16,
    _flags: i32,
    _authority: *const u16,
    _context: *mut c_void,
    out: *mut *mut c_void,
) -> HResult {
    // Windows checks both of these and leaves the caller's pointer as it
    // was, which is not the same as clearing it.
    if out.is_null() || path.is_null() {
        return WBEM_E_INVALID_PARAMETER;
    }
    put(out, ptr::null_mut());
    say_namespace(path);
    WBEM_E_INVALID_NAMESPACE
}

static LOCATOR_VTABLE: VTable<4> = VTable([
    locator_query as *const (),
    locator_add_ref as *const (),
    locator_release as *const (),
    connect_server as *const (),
]);

/// A new locator, asked for the interface the caller wants (ole32's
/// CoCreateInstance, through the class object's CreateInstance). Each
/// creation is a locator of its own, as Windows' class object makes one.
pub fn new_object(riid: *const Guid, out: *mut *mut c_void) -> HResult {
    if riid.is_null() {
        return E_POINTER;
    }
    let Some(locator) = try_box(Locator { vtable: &LOCATOR_VTABLE, refs: AtomicU32::new(1) })
    else {
        record(b"WbemLocator(out of memory)", LEDGER_OTHER, 0);
        return E_OUTOFMEMORY;
    };
    record(b"WbemLocator(created)", crate::LEDGER_REACHED, 0);
    let hr = locator_query(locator.cast::<c_void>(), riid, out);
    // The creation's own reference: what the caller holds now is the
    // interface it asked for, and a refused interface frees the locator.
    locator_release(locator.cast::<c_void>());
    hr
}
