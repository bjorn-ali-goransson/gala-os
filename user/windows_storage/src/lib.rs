//! gala's windows.storage.dll: the Windows Runtime class
//! Windows.Security.EnterpriseData.ProtectionPolicyManager (the DLL
//! Windows registers it from), which a program asks whether a file, a
//! buffer or an identity is under Windows Information Protection before
//! it opens or saves anything. Word's start-up asks for it and used to
//! be told the class does not exist (ROADMAP OF). Registered under
//! `HKLM\SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId` in both
//! registry views (kernel/src/nt/registry.seed); ole32's
//! RoGetActivationFactory loads this DLL and calls
//! DllGetActivationFactory.
//!
//! What Windows answers for the factory, measured on the pinned build
//! before gala served the class and kept by `combase_test` (x64 and
//! x86):
//! - RoGetActivationFactory for IActivationFactory hands it over. Its
//!   QueryInterface answers IUnknown, IInspectable, IActivationFactory
//!   and IAgileObject with the factory itself, and refuses an IID
//!   nothing names with the caller's pointer left NULL.
//! - GetTrustLevel is BaseTrust. GetRuntimeClassName is
//!   E_ILLEGAL_METHOD_CALL: a factory is not an instance and has no
//!   runtime class name of its own.
//! - ActivateInstance is E_NOTIMPL. Every member of the class is
//!   static, so there is no instance to make -- which is why serving
//!   the class is serving its statics and nothing else.
//! - GetIids names five interfaces: IActivationFactory and the class's
//!   four static ones, in this order -- Statics
//!   {C0BFFC66-8C3D-4D56-8804-C68F0AD32EC5}, Statics2
//!   {B68F9A8C-39E0-4649-B2E4-070AB8A579B3}, Statics3
//!   {48FF9E8C-6A6F-4D9F-BCED-18AB537AA015} and Statics4
//!   {20B794DB-CCBD-490F-8C83-49CCB77AEA6C} -- and QueryInterface
//!   answers every one of them with the factory itself.
//!
//! Limits, each recorded where it is met rather than guessed at
//! (ROADMAP OF, OBSERVABILITY): the four static interfaces are refused,
//! and each has a row of its own, so that one run names which of them
//! the program wanted before a single one of their methods is written;
//! GetIids answers an empty list for the same reason, the list being
//! what gala serves rather than what Windows does; and IMarshal, which
//! Windows' factory answers, is refused -- nothing inside one process
//! marshals a factory. An IID none of those names leaves a row carrying
//! the IID itself, so an interface nobody has thought of is named too.

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use core::ffi::c_void;

#[cfg(target_arch = "x86")]
use ntrt as _;

#[cfg(not(target_arch = "x86"))]
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn __CxxFrameHandler3();
    fn __chkstk();
}

#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
}

// The HSTRING functions (the API set resolves to the DLL that has them).
#[cfg_attr(
    target_arch = "x86",
    link(
        name = "api-ms-win-core-winrt-string-l1-1-0",
        kind = "raw-dylib",
        import_name_type = "undecorated"
    )
)]
#[cfg_attr(
    not(target_arch = "x86"),
    link(name = "api-ms-win-core-winrt-string-l1-1-0", kind = "raw-dylib")
)]
unsafe extern "system" {
    fn WindowsGetStringRawBuffer(s: HString, len: *mut u32) -> *const u16;
}

type HResult = i32;
type Guid = [u8; 16];
type HString = *mut c_void;

const S_OK: HResult = 0;
const S_FALSE: HResult = 1;
const E_NOTIMPL: HResult = 0x8000_4001u32 as i32;
const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
const E_POINTER: HResult = 0x8000_4003u32 as i32;
const E_INVALIDARG: HResult = 0x8007_0057u32 as i32;
const CLASS_E_CLASSNOTAVAILABLE: HResult = 0x8004_0111u32 as i32;
/// E_ILLEGAL_METHOD_CALL: GetRuntimeClassName of a factory (measured).
const E_ILLEGAL_METHOD_CALL: HResult = 0x8000_000eu32 as i32;

const LEDGER_UNSUPPORTED: u32 = 2;
const LEDGER_REACHED: u32 = 9;

/// A GUID from its parts, in the memory order a COM IID has.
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
const IID_IMARSHAL: Guid = guid(3, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_IACTIVATIONFACTORY: Guid = guid(0x35, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_IINSPECTABLE: Guid =
    guid(0xaf86e2e0, 0xb12d, 0x4c6a, [0x9c, 0x5a, 0xd7, 0xaa, 0x65, 0x10, 0x1e, 0x90]);
const IID_IAGILEOBJECT: Guid =
    guid(0x94ea2b94, 0xe9cc, 0x49e0, [0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90]);

/// The class's four static interfaces, in the order GetIids names them
/// on Windows, with the name each row carries.
const STATICS: [(Guid, &[u8]); 4] = [
    (
        guid(0xc0bffc66, 0x8c3d, 0x4d56, [0x88, 0x04, 0xc6, 0x8f, 0x0a, 0xd3, 0x2e, 0xc5]),
        b"windows.storage.dll!IProtectionPolicyManagerStatics",
    ),
    (
        guid(0xb68f9a8c, 0x39e0, 0x4649, [0xb2, 0xe4, 0x07, 0x0a, 0xb8, 0xa5, 0x79, 0xb3]),
        b"windows.storage.dll!IProtectionPolicyManagerStatics2",
    ),
    (
        guid(0x48ff9e8c, 0x6a6f, 0x4d9f, [0xbc, 0xed, 0x18, 0xab, 0x53, 0x7a, 0xa0, 0x15]),
        b"windows.storage.dll!IProtectionPolicyManagerStatics3",
    ),
    (
        guid(0x20b794db, 0xccbd, 0x490f, [0x8c, 0x83, 0x49, 0xcc, 0xb7, 0x7a, 0xea, 0x6c]),
        b"windows.storage.dll!IProtectionPolicyManagerStatics4",
    ),
];

const CLASS_NAME: &str = "Windows.Security.EnterpriseData.ProtectionPolicyManager";

/// A vtable (function addresses).
struct VTable<const N: usize>([*const (); N]);
// SAFETY: function addresses only.
unsafe impl<const N: usize> Sync for VTable<N> {}

fn put<T>(out: *mut T, value: T) {
    // SAFETY: the caller's output pointer (checked non-null by callers).
    unsafe { out.write(value) };
}

fn record(text: &[u8], what: u32, detail: u64) {
    // SAFETY: a valid buffer.
    unsafe { GalaRecordMissing(text.as_ptr(), text.len(), what, detail) };
}

/// `head` and then `iid` written out, as one row's name: an interface
/// nothing here names is still named by the row it leaves.
///
/// The IID is written the way it is written down -- 1f0c9a71-5b25-...,
/// the first three fields read as numbers -- and not in the order its
/// bytes sit in memory, so that the row can be matched against an IID
/// in a header or a documentation page without being read backwards.
fn record_iid(head: &[u8], iid: &Guid) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    /// Each field's bytes, most significant first, and whether a dash
    /// follows it: the four fields a GUID's text is written in, then its
    /// last eight bytes in the order they lie.
    const ORDER: [(usize, bool); 16] = [
        (3, false),
        (2, false),
        (1, false),
        (0, true),
        (5, false),
        (4, true),
        (7, false),
        (6, true),
        (8, false),
        (9, true),
        (10, false),
        (11, false),
        (12, false),
        (13, false),
        (14, false),
        (15, false),
    ];
    let mut line = [0u8; 128];
    let mut n = head.len().min(line.len() - 38);
    line[..n].copy_from_slice(&head[..n]);
    for (at, dash) in ORDER {
        let b = iid[at];
        line[n] = DIGITS[usize::from(b >> 4)];
        line[n + 1] = DIGITS[usize::from(b & 15)];
        n += 2;
        if dash {
            line[n] = b'-';
            n += 1;
        }
    }
    line[n] = b')';
    record(&line[..n + 1], LEDGER_UNSUPPORTED, 0);
}

// ---- The factory ----

extern "system" fn factory_query(this: usize, iid: *const Guid, out: *mut usize) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, 0);
    if iid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's IID.
    let iid = unsafe { *iid };
    if [IID_IUNKNOWN, IID_IINSPECTABLE, IID_IACTIVATIONFACTORY, IID_IAGILEOBJECT].contains(&iid) {
        put(out, this);
        return S_OK;
    }
    // The four statics are the class itself: a row each, so that one run
    // names the one the program wanted.
    for (candidate, name) in STATICS {
        if candidate == iid {
            record(name, LEDGER_UNSUPPORTED, 0);
            return E_NOINTERFACE;
        }
    }
    if iid == IID_IMARSHAL {
        record(b"windows.storage.dll!IProtectionPolicyManager(IMarshal)", LEDGER_UNSUPPORTED, 0);
        return E_NOINTERFACE;
    }
    record_iid(b"windows.storage.dll!IProtectionPolicyManager(QI ", &iid);
    E_NOINTERFACE
}

/// The factory is static: its counts are nominal (one held by the DLL),
/// as Windows' factory gives 1 after a caller's last Release.
extern "system" fn factory_add_ref(_this: usize) -> u32 {
    2
}
extern "system" fn factory_release(_this: usize) -> u32 {
    1
}

/// IInspectable::GetIids: the empty list, until a static interface is
/// served. Windows names five (the header comment lists them).
extern "system" fn get_iids(_this: usize, count: *mut u32, iids: *mut *mut Guid) -> HResult {
    if count.is_null() || iids.is_null() {
        return E_POINTER;
    }
    put(count, 0);
    put(iids, core::ptr::null_mut());
    record(b"windows.storage.dll!IProtectionPolicyManager(GetIids)", LEDGER_UNSUPPORTED, 0);
    S_OK
}

/// IInspectable::GetRuntimeClassName of a factory: E_ILLEGAL_METHOD_CALL
/// on Windows, a factory having no instance to name (measured).
extern "system" fn class_name(_this: usize, out: *mut HString) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, core::ptr::null_mut());
    E_ILLEGAL_METHOD_CALL
}

extern "system" fn get_trust_level(_this: usize, level: *mut i32) -> HResult {
    if level.is_null() {
        return E_POINTER;
    }
    put(level, 0); // BaseTrust
    S_OK
}

/// IActivationFactory::ActivateInstance: E_NOTIMPL, as on Windows --
/// every member of the class is static and there is no instance to make.
extern "system" fn activate_instance(_this: usize, out: *mut usize) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, 0);
    E_NOTIMPL
}

static FACTORY_VTABLE: VTable<7> = VTable([
    factory_query as *const (),
    factory_add_ref as *const (),
    factory_release as *const (),
    get_iids as *const (),
    class_name as *const (),
    get_trust_level as *const (),
    activate_instance as *const (),
]);

/// The factory object: its vtable pointer.
#[repr(C)]
struct Factory(*const ());
// SAFETY: immutable.
unsafe impl Sync for Factory {}
static FACTORY: Factory = Factory(&FACTORY_VTABLE as *const VTable<7> as *const ());

/// DllGetActivationFactory: ProtectionPolicyManager's factory;
/// CLASS_E_CLASSNOTAVAILABLE for any other class (recorded with its
/// name, so that a class this DLL is asked for and does not serve is
/// named rather than guessed at).
#[unsafe(no_mangle)]
pub extern "system" fn DllGetActivationFactory(class: HString, out: *mut usize) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, 0);
    let mut len = 0u32;
    // SAFETY: the caller's HSTRING (NULL is the empty string).
    let p = unsafe { WindowsGetStringRawBuffer(class, &mut len) };
    let mut text = [0u8; 96];
    let n = (len as usize).min(text.len());
    for (i, slot) in text.iter_mut().take(n).enumerate() {
        // SAFETY: the string's `len` units.
        let c = unsafe { *p.add(i) };
        *slot = if (0x20..0x7f).contains(&c) { c as u8 } else { b'?' };
    }
    if &text[..n] != CLASS_NAME.as_bytes() || len as usize != CLASS_NAME.len() {
        let mut line = [0u8; 200];
        let head = b"windows.storage.dll!DllGetActivationFactory(";
        line[..head.len()].copy_from_slice(head);
        line[head.len()..head.len() + n].copy_from_slice(&text[..n]);
        line[head.len() + n] = b')';
        record(&line[..head.len() + n + 1], LEDGER_UNSUPPORTED, 0);
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    record(b"windows.storage.dll!ProtectionPolicyManager(factory)", LEDGER_REACHED, 0);
    put(out, &FACTORY as *const Factory as usize);
    S_OK
}

/// DllCanUnloadNow: never (its factory is static).
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HResult {
    S_FALSE
}

/// DllMain (the entry point our link flags name).
#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup(_instance: usize, _reason: u32, _reserved: usize) -> i32 {
    1
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
