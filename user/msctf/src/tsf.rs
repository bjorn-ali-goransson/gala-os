//! The Text Services Framework's objects: the thread manager the class
//! TF_ThreadMgr serves, the document managers it makes, the contexts a
//! document manager stacks, and the two enumerators over them.
//!
//! gala has no text services -- no input method, no handwriting, no
//! speech -- so nothing here ever calls a program back. What it does
//! have is the bookkeeping a program's own code depends on while it
//! starts up and while its windows come and go: client ids from
//! Activate, document managers, a context stack with a base context from
//! birth, and which document manager has the focus. Those are the calls
//! a text-less Windows answers the same way, and `msctf_test` holds gala
//! to the answers measured on Windows.
//!
//! Everything a text service would be needed for -- key event sinks,
//! compartments, UI elements, function providers, edit sessions,
//! selections, properties -- records what was asked and says it is not
//! implemented, so a program that needs more than bookkeeping says in
//! the log exactly what it wanted rather than failing silently.
//!
//! One thread manager per thread, as Windows has: two creations on one
//! thread are one object (measured), and a thread's manager lives in a
//! TLS slot.

use core::cell::Cell;
use core::ffi::c_void;
use core::mem::offset_of;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use crate::{
    E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, Guid, HResult, IID_IUNKNOWN,
    LEDGER_NOT_IMPLEMENTED, LEDGER_OTHER, LEDGER_REACHED, LEDGER_UNSUPPORTED, S_FALSE, S_OK,
    VTable, free_box, guid, put, record, record_iid, try_box,
};

const E_FAIL: HResult = 0x8000_4005u32 as i32;

// The interfaces these objects answer (msctf.h).
const IID_ITFTHREADMGR: Guid =
    guid(0xaa80_e801, 0x2021, 0x11d2, [0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e]);
const IID_ITFTHREADMGREX: Guid =
    guid(0x3e90_ade3, 0x7594, 0x4cb0, [0xbb, 0x58, 0x69, 0x62, 0x8f, 0x5f, 0x45, 0x8c]);
const IID_ITFSOURCE: Guid =
    guid(0x4ea4_8a35, 0x60ae, 0x446f, [0x8f, 0xd6, 0xe6, 0xa8, 0xd8, 0x24, 0x59, 0xf7]);
const IID_ITFKEYSTROKEMGR: Guid =
    guid(0xaa80_e7f0, 0x2021, 0x11d2, [0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e]);
const IID_ITFMESSAGEPUMP: Guid =
    guid(0x8f1b_8ad8, 0x0b6b, 0x4874, [0x90, 0xc5, 0xbd, 0x76, 0x01, 0x1e, 0x8f, 0x7c]);
const IID_ITFCOMPARTMENTMGR: Guid =
    guid(0x7dcf_57ac, 0x18ad, 0x438b, [0x82, 0x4d, 0x97, 0x9b, 0xff, 0xb7, 0x4b, 0x7c]);
const IID_ITFUIELEMENTMGR: Guid =
    guid(0xea1e_a135, 0x19df, 0x11d7, [0xa6, 0xd2, 0x00, 0x06, 0x5b, 0x84, 0x43, 0x5c]);
const IID_ITFDOCUMENTMGR: Guid =
    guid(0xaa80_e7f4, 0x2021, 0x11d2, [0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e]);
const IID_ITFCONTEXT: Guid =
    guid(0xaa80_e7fd, 0x2021, 0x11d2, [0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e]);
const IID_IENUMTFDOCUMENTMGRS: Guid =
    guid(0xaa80_e808, 0x2021, 0x11d2, [0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e]);
const IID_IENUMTFCONTEXTS: Guid =
    guid(0x8f1a_7ea6, 0x1654, 0x4502, [0xa8, 0x6e, 0xb2, 0x90, 0x23, 0x44, 0xd5, 0x07]);

/// TF_POPF_ALL: Pop's one flag. Without it Pop leaves the last pushed
/// context alone and fails, which is what Windows does (`msctf_test`).
const TF_POPF_ALL: u32 = 1;

/// How many document managers a thread may have at once, and how many
/// contexts one document manager may stack. A program that wants more
/// says so in the ledger (`document managers: the table is full`) rather
/// than growing a list the DLL cannot grow without a heap failure path;
/// Word's start-up uses a handful.
const MAX_DOCS: usize = 32;
const MAX_CONTEXTS: usize = 8;

// ---- The thread manager ----

/// The object CLSID_TF_ThreadMgr creates: one per thread. Its first word
/// is the ITfThreadMgrEx vtable, whose first fourteen slots are
/// ITfThreadMgr's (the interface it derives from), so one vtable answers
/// both. The five fields after it are tear-off vtables: a pointer to one
/// of them is the interface pointer handed to a program, and the object
/// itself is `this` minus that field's offset.
#[repr(C)]
pub struct ThreadMgr {
    vtable: *const VTable<16>,
    source: *const VTable<5>,
    keystrokes: *const VTable<17>,
    pump: *const VTable<7>,
    compartments: *const VTable<6>,
    elements: *const VTable<8>,
    refs: AtomicU32,
    /// The thread's client id, handed out by every Activate. Windows'
    /// ids are opaque and what it answers depends on what the program
    /// did before (`msctf_test`), so gala gives a thread one id and
    /// stands by it. Zero is TF_CLIENTID_NULL, so ids start at 1.
    client: Cell<u32>,
    /// What ActivateEx was last given, which GetActiveFlags answers.
    flags: Cell<u32>,
    /// The document managers made on this thread, held without a
    /// reference: a document manager takes itself out when its last
    /// reference goes.
    docs: [Cell<*mut DocumentMgr>; MAX_DOCS],
    /// The document manager with the focus, held with a reference.
    focus: Cell<*mut DocumentMgr>,
}

/// The thread manager of the calling thread, as the TLS slot holds it
/// (null when the thread has none yet).
fn mgr_of(this: *mut c_void) -> *mut ThreadMgr {
    this.cast::<ThreadMgr>()
}

extern "system" fn thread_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() || riid.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let mgr = mgr_of(this);
    // SAFETY: the caller's IID.
    let iid = unsafe { *riid };
    // SAFETY: a live thread manager.
    let fields = unsafe { &*mgr };
    let answer: *mut c_void =
        if iid == IID_IUNKNOWN || iid == IID_ITFTHREADMGR || iid == IID_ITFTHREADMGREX {
            mgr.cast()
        } else if iid == IID_ITFSOURCE {
            ptr::from_ref(&fields.source).cast_mut().cast()
        } else if iid == IID_ITFKEYSTROKEMGR {
            ptr::from_ref(&fields.keystrokes).cast_mut().cast()
        } else if iid == IID_ITFMESSAGEPUMP {
            ptr::from_ref(&fields.pump).cast_mut().cast()
        } else if iid == IID_ITFCOMPARTMENTMGR {
            ptr::from_ref(&fields.compartments).cast_mut().cast()
        } else if iid == IID_ITFUIELEMENTMGR {
            ptr::from_ref(&fields.elements).cast_mut().cast()
        } else {
            record_iid("QI? the thread manager", &iid);
            return E_NOINTERFACE;
        };
    thread_add_ref(mgr.cast());
    put(out, answer);
    S_OK
}

extern "system" fn thread_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live thread manager.
    unsafe { (*mgr_of(this)).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

extern "system" fn thread_release(this: *mut c_void) -> u32 {
    let mgr = mgr_of(this);
    // SAFETY: a live thread manager.
    let left = unsafe { (*mgr).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: the last reference is gone.
        unsafe {
            let focus = (*mgr).focus.replace(ptr::null_mut());
            if !focus.is_null() {
                doc_release(focus.cast());
            }
            crate::forget_thread_mgr(mgr);
            record(b"the thread manager is gone", LEDGER_REACHED, 0);
            free_box(mgr);
        }
    }
    left
}

/// Activate: a client id for the caller. Windows hands out a non-zero
/// id, a different one each time, and E_INVALIDARG for no output
/// (measured).
extern "system" fn thread_activate(this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: a live thread manager.
    let mgr = unsafe { &*mgr_of(this) };
    let mut id = mgr.client.get();
    if id == 0 {
        // One more than the thread managers made so far, so two threads
        // do not share an id.
        static NEXT: AtomicU32 = AtomicU32::new(1);
        id = NEXT.fetch_add(1, Ordering::Relaxed).max(1);
        mgr.client.set(id);
    }
    put(out, id);
    record(b"ITfThreadMgr::Activate", LEDGER_REACHED, u64::from(id));
    S_OK
}

/// ActivateEx(out, flags): Activate, and the flags GetActiveFlags
/// answers with.
extern "system" fn thread_activate_ex(this: *mut c_void, out: *mut u32, flags: u32) -> HResult {
    let hr = thread_activate(this, out);
    if hr == S_OK {
        // SAFETY: a live thread manager.
        unsafe { &*mgr_of(this) }.flags.set(flags);
        record(b"ITfThreadMgrEx::ActivateEx(flags)", LEDGER_REACHED, u64::from(flags));
    }
    hr
}

extern "system" fn thread_active_flags(this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: a live thread manager.
    put(out, unsafe { &*mgr_of(this) }.flags.get());
    S_OK
}

/// Deactivate: S_OK whether or not the thread was ever activated, as
/// Windows answers (measured).
extern "system" fn thread_deactivate(_this: *mut c_void) -> HResult {
    record(b"ITfThreadMgr::Deactivate", LEDGER_REACHED, 0);
    S_OK
}

extern "system" fn thread_create_doc(this: *mut c_void, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let mgr = mgr_of(this);
    new_document_mgr(mgr, out)
}

extern "system" fn thread_enum_docs(this: *mut c_void, out: *mut *mut c_void) -> HResult {
    new_enumerator(Enumerated::Documents(mgr_of(this)), out)
}

/// GetFocus: S_FALSE and nothing when no document manager has the focus,
/// which is how Windows answers before the first SetFocus (measured).
extern "system" fn thread_get_focus(this: *mut c_void, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    // SAFETY: a live thread manager.
    let focus = unsafe { &*mgr_of(this) }.focus.get();
    if focus.is_null() {
        return S_FALSE;
    }
    doc_add_ref(focus.cast());
    put(out, focus.cast());
    S_OK
}

/// SetFocus(a document manager or nothing): S_OK either way (measured).
extern "system" fn thread_set_focus(this: *mut c_void, doc: *mut c_void) -> HResult {
    // SAFETY: a live thread manager.
    let mgr = unsafe { &*mgr_of(this) };
    if !doc.is_null() {
        doc_add_ref(doc);
    }
    let previous = mgr.focus.replace(doc.cast::<DocumentMgr>());
    if !previous.is_null() {
        doc_release(previous.cast());
    }
    record(b"ITfThreadMgr::SetFocus", LEDGER_REACHED, u64::from(!doc.is_null()));
    S_OK
}

extern "system" fn thread_associate_focus(
    _this: *mut c_void,
    _hwnd: usize,
    _doc: *mut c_void,
    previous: *mut *mut c_void,
) -> HResult {
    put(previous, ptr::null_mut());
    record(b"ITfThreadMgr::AssociateFocus", LEDGER_NOT_IMPLEMENTED, 0);
    E_NOTIMPL
}

/// IsThreadFocus: no. gala has no text services, so no thread of a
/// program ever holds the input focus on their behalf; Windows answers
/// the same for a thread whose window is not in front (measured).
extern "system" fn thread_is_focus(_this: *mut c_void, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    put(out, 0);
    record(b"ITfThreadMgr::IsThreadFocus(no)", LEDGER_REACHED, 0);
    S_OK
}

extern "system" fn thread_function_provider(
    _this: *mut c_void,
    _clsid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    put(out, ptr::null_mut());
    record(b"ITfThreadMgr::GetFunctionProvider", LEDGER_NOT_IMPLEMENTED, 0);
    E_NOTIMPL
}

extern "system" fn thread_enum_providers(_this: *mut c_void, out: *mut *mut c_void) -> HResult {
    put(out, ptr::null_mut());
    record(b"ITfThreadMgr::EnumFunctionProviders", LEDGER_NOT_IMPLEMENTED, 0);
    E_NOTIMPL
}

extern "system" fn thread_global_compartment(_this: *mut c_void, out: *mut *mut c_void) -> HResult {
    put(out, ptr::null_mut());
    record(b"ITfThreadMgr::GetGlobalCompartment", LEDGER_NOT_IMPLEMENTED, 0);
    E_NOTIMPL
}

static THREAD_VTABLE: VTable<16> = VTable([
    thread_query as *const (),
    thread_add_ref as *const (),
    thread_release as *const (),
    thread_activate as *const (),
    thread_deactivate as *const (),
    thread_create_doc as *const (),
    thread_enum_docs as *const (),
    thread_get_focus as *const (),
    thread_set_focus as *const (),
    thread_associate_focus as *const (),
    thread_is_focus as *const (),
    thread_function_provider as *const (),
    thread_enum_providers as *const (),
    thread_global_compartment as *const (),
    thread_activate_ex as *const (),
    thread_active_flags as *const (),
]);

/// The IUnknown of a tear-off: `this` points at one of the thread
/// manager's vtable fields, so the object is that address minus the
/// field's offset.
macro_rules! tear_off_unknown {
    ($field:ident, $query:ident, $add_ref:ident, $release:ident) => {
        fn $field(this: *mut c_void) -> *mut c_void {
            // SAFETY: `this` is the address of the thread manager's
            // `$field`, which this DLL only ever hands out from
            // `thread_query`.
            unsafe { this.byte_sub(offset_of!(ThreadMgr, $field)) }
        }
        extern "system" fn $query(
            this: *mut c_void,
            riid: *const Guid,
            out: *mut *mut c_void,
        ) -> HResult {
            thread_query($field(this), riid, out)
        }
        extern "system" fn $add_ref(this: *mut c_void) -> u32 {
            thread_add_ref($field(this))
        }
        extern "system" fn $release(this: *mut c_void) -> u32 {
            thread_release($field(this))
        }
    };
}

tear_off_unknown!(source, source_query, source_add_ref, source_release);
tear_off_unknown!(keystrokes, keys_query, keys_add_ref, keys_release);
tear_off_unknown!(pump, pump_query, pump_add_ref, pump_release);
tear_off_unknown!(compartments, comp_query, comp_add_ref, comp_release);
tear_off_unknown!(elements, ui_query, ui_add_ref, ui_release);

/// A method of an interface gala answers only to say that a text
/// service's half of it is not here: the name goes to the ledger and the
/// answer is E_NOTIMPL. `what` is the first output to clear, if any.
macro_rules! not_implemented {
    ($name:ident, $text:expr) => {
        extern "system" fn $name(_this: *mut c_void) -> HResult {
            record($text, LEDGER_NOT_IMPLEMENTED, 0);
            E_NOTIMPL
        }
    };
}

// ITfSource: a program advises its sinks and nothing ever fires them.
// AdviseSink hands back a cookie so UnadviseSink has something to take,
// and the IID it advised is recorded: that names the notification the
// program expected (ARCHITECTURE "The Text Services Framework").
extern "system" fn source_advise(
    _this: *mut c_void,
    riid: *const Guid,
    _sink: *mut c_void,
    cookie: *mut u32,
) -> HResult {
    if cookie.is_null() || riid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's IID.
    let iid = unsafe { *riid };
    record_iid("ITfSource::AdviseSink", &iid);
    // A cookie that is not TF_INVALID_COOKIE and tells the sinks apart.
    static NEXT: AtomicU32 = AtomicU32::new(1);
    put(cookie, NEXT.fetch_add(1, Ordering::Relaxed));
    S_OK
}

extern "system" fn source_unadvise(_this: *mut c_void, cookie: u32) -> HResult {
    record(b"ITfSource::UnadviseSink", LEDGER_REACHED, u64::from(cookie));
    S_OK
}

static SOURCE_VTABLE: VTable<5> = VTable([
    source_query as *const (),
    source_add_ref as *const (),
    source_release as *const (),
    source_advise as *const (),
    source_unadvise as *const (),
]);

// ITfKeystrokeMgr: gala delivers keys through the window message queue
// (imm32 and user32), never through a text service, so every one of
// these is a text service's half.
not_implemented!(keys_advise, b"ITfKeystrokeMgr::AdviseKeyEventSink");
not_implemented!(keys_unadvise, b"ITfKeystrokeMgr::UnadviseKeyEventSink");
not_implemented!(keys_foreground, b"ITfKeystrokeMgr::GetForeground");
not_implemented!(keys_test_down, b"ITfKeystrokeMgr::TestKeyDown");
not_implemented!(keys_test_up, b"ITfKeystrokeMgr::TestKeyUp");
not_implemented!(keys_down, b"ITfKeystrokeMgr::KeyDown");
not_implemented!(keys_up, b"ITfKeystrokeMgr::KeyUp");
not_implemented!(keys_get_preserved, b"ITfKeystrokeMgr::GetPreservedKey");
not_implemented!(keys_is_preserved, b"ITfKeystrokeMgr::IsPreservedKey");
not_implemented!(keys_preserve, b"ITfKeystrokeMgr::PreserveKey");
not_implemented!(keys_unpreserve, b"ITfKeystrokeMgr::UnpreserveKey");
not_implemented!(keys_set_description, b"ITfKeystrokeMgr::SetPreservedKeyDescription");
not_implemented!(keys_get_description, b"ITfKeystrokeMgr::GetPreservedKeyDescription");
not_implemented!(keys_simulate, b"ITfKeystrokeMgr::SimulatePreservedKey");

static KEYS_VTABLE: VTable<17> = VTable([
    keys_query as *const (),
    keys_add_ref as *const (),
    keys_release as *const (),
    keys_advise as *const (),
    keys_unadvise as *const (),
    keys_foreground as *const (),
    keys_test_down as *const (),
    keys_test_up as *const (),
    keys_down as *const (),
    keys_up as *const (),
    keys_get_preserved as *const (),
    keys_is_preserved as *const (),
    keys_preserve as *const (),
    keys_unpreserve as *const (),
    keys_set_description as *const (),
    keys_get_description as *const (),
    keys_simulate as *const (),
]);

// ITfMessagePump: a program that pumps its messages through TSF gets
// user32's own pump, because no text service is there to eat a message
// first. The arguments are user32's, passed straight through.
#[cfg_attr(
    target_arch = "x86",
    link(name = "user32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "user32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetMessageA(msg: *mut c_void, hwnd: usize, first: u32, last: u32) -> i32;
    fn GetMessageW(msg: *mut c_void, hwnd: usize, first: u32, last: u32) -> i32;
    fn PeekMessageA(msg: *mut c_void, hwnd: usize, first: u32, last: u32, remove: u32) -> i32;
    fn PeekMessageW(msg: *mut c_void, hwnd: usize, first: u32, last: u32, remove: u32) -> i32;
}

/// PeekMessage(A|W)(msg, hwnd, first, last, flags, eaten): user32's
/// PeekMessage, and nothing is ever eaten by a text service.
macro_rules! peek {
    ($name:ident, $user32:ident, $text:expr) => {
        extern "system" fn $name(
            _this: *mut c_void,
            msg: *mut c_void,
            hwnd: usize,
            first: u32,
            last: u32,
            flags: u32,
            eaten: *mut i32,
        ) -> HResult {
            if msg.is_null() || eaten.is_null() {
                return E_INVALIDARG;
            }
            put(eaten, 0);
            // SAFETY: the caller's MSG, passed on as it came.
            let got = unsafe { $user32(msg, hwnd, first, last, flags) };
            record($text, LEDGER_REACHED, u64::from(got != 0));
            S_OK
        }
    };
}

peek!(pump_peek_a, PeekMessageA, b"ITfMessagePump::PeekMessageA");
peek!(pump_peek_w, PeekMessageW, b"ITfMessagePump::PeekMessageW");

/// GetMessage(A|W)(msg, hwnd, first, last, eaten): user32's GetMessage.
/// Its result is a program's own loop condition, so `eaten` carries
/// what user32 answered, WM_QUIT's zero included.
macro_rules! get_message {
    ($name:ident, $user32:ident, $text:expr) => {
        extern "system" fn $name(
            _this: *mut c_void,
            msg: *mut c_void,
            hwnd: usize,
            first: u32,
            last: u32,
            eaten: *mut i32,
        ) -> HResult {
            if msg.is_null() || eaten.is_null() {
                return E_INVALIDARG;
            }
            // SAFETY: the caller's MSG, passed on as it came.
            let got = unsafe { $user32(msg, hwnd, first, last) };
            put(eaten, got);
            record($text, LEDGER_REACHED, got as u32 as u64);
            S_OK
        }
    };
}

get_message!(pump_get_a, GetMessageA, b"ITfMessagePump::GetMessageA");
get_message!(pump_get_w, GetMessageW, b"ITfMessagePump::GetMessageW");

static PUMP_VTABLE: VTable<7> = VTable([
    pump_query as *const (),
    pump_add_ref as *const (),
    pump_release as *const (),
    pump_peek_a as *const (),
    pump_get_a as *const (),
    pump_peek_w as *const (),
    pump_get_w as *const (),
]);

// ITfCompartmentMgr and ITfUIElementMgr: a compartment is a value two
// text services share, and a UI element is one of their windows. There
// are none, and a program that reads or writes one says which
// (`GetCompartment` records the GUID it asked for).
extern "system" fn comp_get(
    _this: *mut c_void,
    guid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    put(out, ptr::null_mut());
    if guid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's GUID.
    record_iid("ITfCompartmentMgr::GetCompartment", unsafe { &*guid });
    E_NOTIMPL
}

extern "system" fn comp_clear(_this: *mut c_void, _client: u32, guid: *const Guid) -> HResult {
    if guid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's GUID.
    record_iid("ITfCompartmentMgr::ClearCompartment", unsafe { &*guid });
    E_NOTIMPL
}

not_implemented!(comp_enum, b"ITfCompartmentMgr::EnumCompartments");

static COMP_VTABLE: VTable<6> = VTable([
    comp_query as *const (),
    comp_add_ref as *const (),
    comp_release as *const (),
    comp_get as *const (),
    comp_clear as *const (),
    comp_enum as *const (),
]);

not_implemented!(ui_begin, b"ITfUIElementMgr::BeginUIElement");
not_implemented!(ui_update, b"ITfUIElementMgr::UpdateUIElement");
not_implemented!(ui_end, b"ITfUIElementMgr::EndUIElement");
not_implemented!(ui_get, b"ITfUIElementMgr::GetUIElement");
not_implemented!(ui_enum, b"ITfUIElementMgr::EnumUIElements");

static UI_VTABLE: VTable<8> = VTable([
    ui_query as *const (),
    ui_add_ref as *const (),
    ui_release as *const (),
    ui_begin as *const (),
    ui_update as *const (),
    ui_end as *const (),
    ui_get as *const (),
    ui_enum as *const (),
]);

/// A thread manager for this thread, with a reference for the caller.
/// Two creations on one thread are one object, as Windows' are
/// (measured), so the thread's manager is kept in a TLS slot.
pub fn new_thread_mgr(riid: *const Guid, out: *mut *mut c_void) -> HResult {
    if riid.is_null() {
        return E_POINTER;
    }
    let existing = crate::thread_mgr();
    if !existing.is_null() {
        return thread_query(existing.cast(), riid, out);
    }
    let Some(mgr) = try_box(ThreadMgr {
        vtable: &THREAD_VTABLE,
        source: &SOURCE_VTABLE,
        keystrokes: &KEYS_VTABLE,
        pump: &PUMP_VTABLE,
        compartments: &COMP_VTABLE,
        elements: &UI_VTABLE,
        refs: AtomicU32::new(1),
        client: Cell::new(0),
        flags: Cell::new(0),
        docs: [const { Cell::new(ptr::null_mut()) }; MAX_DOCS],
        focus: Cell::new(ptr::null_mut()),
    }) else {
        record(b"the thread manager(out of memory)", LEDGER_OTHER, 0);
        return E_OUTOFMEMORY;
    };
    if !crate::remember_thread_mgr(mgr) {
        // Without the slot a second creation would be a second manager,
        // which is not what a program holding both would expect.
        // SAFETY: nobody else has it yet.
        unsafe { free_box(mgr) };
        record(b"the thread manager(no TLS slot)", LEDGER_OTHER, 0);
        return E_OUTOFMEMORY;
    }
    record(b"the thread manager(created)", LEDGER_REACHED, 0);
    let hr = thread_query(mgr.cast(), riid, out);
    thread_release(mgr.cast());
    hr
}

// ---- Document managers ----

/// A document manager: a stack of contexts, with one context from birth
/// that is both its top and its base until something is pushed, as
/// Windows' is (measured). Its thread manager is held without a
/// reference (the thread manager outlives it, and a reference each way
/// would keep both forever).
#[repr(C)]
pub struct DocumentMgr {
    vtable: *const VTable<9>,
    refs: AtomicU32,
    owner: *mut ThreadMgr,
    /// The context a fresh document manager already has.
    base: Cell<*mut Context>,
    /// The contexts a program has pushed, innermost last.
    stack: [Cell<*mut Context>; MAX_CONTEXTS],
    pushed: Cell<usize>,
}

extern "system" fn doc_query(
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
    if iid == IID_IUNKNOWN || iid == IID_ITFDOCUMENTMGR {
        doc_add_ref(this);
        put(out, this);
        return S_OK;
    }
    record_iid("QI? a document manager", &iid);
    E_NOINTERFACE
}

extern "system" fn doc_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live document manager.
    unsafe { (*this.cast::<DocumentMgr>()).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

extern "system" fn doc_release(this: *mut c_void) -> u32 {
    let doc = this.cast::<DocumentMgr>();
    // SAFETY: a live document manager.
    let left = unsafe { (*doc).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: the last reference is gone.
        unsafe {
            let fields = &*doc;
            // Out of the thread's table first, so nothing finds it while
            // it is going.
            if !fields.owner.is_null() {
                for slot in &(*fields.owner).docs {
                    if slot.get() == doc {
                        slot.set(ptr::null_mut());
                    }
                }
            }
            for slot in &fields.stack {
                let ctx = slot.replace(ptr::null_mut());
                if !ctx.is_null() {
                    context_release(ctx.cast());
                }
            }
            let base = fields.base.replace(ptr::null_mut());
            if !base.is_null() {
                context_release(base.cast());
            }
            free_box(doc);
        }
    }
    left
}

extern "system" fn doc_create_context(
    this: *mut c_void,
    client: u32,
    flags: u32,
    store: *mut c_void,
    out: *mut *mut c_void,
    cookie: *mut u32,
) -> HResult {
    if out.is_null() || cookie.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    record(
        if store.is_null() {
            b"ITfDocumentMgr::CreateContext(no text store)" as &[u8]
        } else {
            // The store is never called: there is no text service to
            // read a document through it.
            b"ITfDocumentMgr::CreateContext(with a text store)"
        },
        LEDGER_REACHED,
        u64::from(flags),
    );
    new_context(this.cast::<DocumentMgr>(), client, out, cookie)
}

extern "system" fn doc_push(this: *mut c_void, context: *mut c_void) -> HResult {
    if context.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: a live document manager.
    let doc = unsafe { &*this.cast::<DocumentMgr>() };
    let at = doc.pushed.get();
    if at == MAX_CONTEXTS {
        record(b"ITfDocumentMgr::Push(the stack is full)", LEDGER_UNSUPPORTED, at as u64);
        return E_FAIL;
    }
    context_add_ref(context);
    doc.stack[at].set(context.cast::<Context>());
    doc.pushed.set(at + 1);
    record(b"ITfDocumentMgr::Push", LEDGER_REACHED, (at + 1) as u64);
    S_OK
}

/// Pop(flags): without TF_POPF_ALL the last pushed context stays and the
/// call fails, which is what Windows answers (measured).
extern "system" fn doc_pop(this: *mut c_void, flags: u32) -> HResult {
    // SAFETY: a live document manager.
    let doc = unsafe { &*this.cast::<DocumentMgr>() };
    let at = doc.pushed.get();
    if flags & TF_POPF_ALL != 0 {
        for slot in &doc.stack[..at] {
            let ctx = slot.replace(ptr::null_mut());
            if !ctx.is_null() {
                context_release(ctx.cast());
            }
        }
        doc.pushed.set(0);
        record(b"ITfDocumentMgr::Pop(all)", LEDGER_REACHED, at as u64);
        return S_OK;
    }
    if at < 2 {
        record(b"ITfDocumentMgr::Pop(nothing above the last)", LEDGER_REACHED, at as u64);
        return E_FAIL;
    }
    let ctx = doc.stack[at - 1].replace(ptr::null_mut());
    doc.pushed.set(at - 1);
    if !ctx.is_null() {
        context_release(ctx.cast());
    }
    record(b"ITfDocumentMgr::Pop", LEDGER_REACHED, (at - 1) as u64);
    S_OK
}

/// GetTop: the context last pushed, or the one the document manager was
/// born with.
extern "system" fn doc_get_top(this: *mut c_void, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    // SAFETY: a live document manager.
    let doc = unsafe { &*this.cast::<DocumentMgr>() };
    let at = doc.pushed.get();
    let top = if at == 0 { doc.base.get() } else { doc.stack[at - 1].get() };
    if top.is_null() {
        return S_FALSE;
    }
    context_add_ref(top.cast());
    put(out, top.cast());
    S_OK
}

extern "system" fn doc_get_base(this: *mut c_void, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    // SAFETY: a live document manager.
    let base = unsafe { &*this.cast::<DocumentMgr>() }.base.get();
    if base.is_null() {
        return S_FALSE;
    }
    context_add_ref(base.cast());
    put(out, base.cast());
    S_OK
}

/// EnumContexts: the pushed ones. A fresh document manager's enumerator
/// is empty even though it has a base context, as Windows' is
/// (measured).
extern "system" fn doc_enum_contexts(this: *mut c_void, out: *mut *mut c_void) -> HResult {
    new_enumerator(Enumerated::Contexts(this.cast::<DocumentMgr>()), out)
}

static DOC_VTABLE: VTable<9> = VTable([
    doc_query as *const (),
    doc_add_ref as *const (),
    doc_release as *const (),
    doc_create_context as *const (),
    doc_push as *const (),
    doc_pop as *const (),
    doc_get_top as *const (),
    doc_get_base as *const (),
    doc_enum_contexts as *const (),
]);

/// A document manager for `owner`, with its base context, in the
/// thread's table.
fn new_document_mgr(owner: *mut ThreadMgr, out: *mut *mut c_void) -> HResult {
    // SAFETY: a live thread manager.
    let fields = unsafe { &*owner };
    let Some(free) = fields.docs.iter().position(|slot| slot.get().is_null()) else {
        record(b"document managers(the table is full)", LEDGER_UNSUPPORTED, MAX_DOCS as u64);
        return E_OUTOFMEMORY;
    };
    let Some(doc) = try_box(DocumentMgr {
        vtable: &DOC_VTABLE,
        refs: AtomicU32::new(1),
        owner,
        base: Cell::new(ptr::null_mut()),
        stack: [const { Cell::new(ptr::null_mut()) }; MAX_CONTEXTS],
        pushed: Cell::new(0),
    }) else {
        record(b"a document manager(out of memory)", LEDGER_OTHER, 0);
        return E_OUTOFMEMORY;
    };
    // The context it is born with.
    let mut base: *mut c_void = ptr::null_mut();
    let mut cookie = 0u32;
    if new_context(doc, 0, &raw mut base, &raw mut cookie) != S_OK {
        // SAFETY: nobody else has it yet.
        unsafe { free_box(doc) };
        return E_OUTOFMEMORY;
    }
    // SAFETY: just created.
    unsafe { &*doc }.base.set(base.cast::<Context>());
    fields.docs[free].set(doc);
    record(b"ITfThreadMgr::CreateDocumentMgr", LEDGER_REACHED, free as u64);
    put(out, doc.cast());
    S_OK
}

// ---- Contexts ----

/// A context: what a text service would read a document through. gala
/// keeps the structure a program's own code walks -- which document
/// manager it belongs to -- and answers every text-service call with
/// what it is: not implemented, and recorded.
#[repr(C)]
pub struct Context {
    vtable: *const VTable<18>,
    refs: AtomicU32,
    /// Held without a reference: the document manager owns this.
    owner: *mut DocumentMgr,
    client: u32,
}

extern "system" fn context_query(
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
    if iid == IID_IUNKNOWN || iid == IID_ITFCONTEXT {
        context_add_ref(this);
        put(out, this);
        return S_OK;
    }
    record_iid("QI? a context", &iid);
    E_NOINTERFACE
}

extern "system" fn context_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live context.
    unsafe { (*this.cast::<Context>()).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

extern "system" fn context_release(this: *mut c_void) -> u32 {
    let context = this.cast::<Context>();
    // SAFETY: a live context.
    let left = unsafe { (*context).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: the last reference is gone.
        unsafe { free_box(context) };
    }
    left
}

/// GetDocumentMgr: the document manager this context belongs to.
extern "system" fn context_document_mgr(this: *mut c_void, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    // SAFETY: a live context.
    let owner = unsafe { &*this.cast::<Context>() }.owner;
    if owner.is_null() {
        return E_FAIL;
    }
    doc_add_ref(owner.cast());
    put(out, owner.cast());
    S_OK
}

/// InWriteSession(client, out): no. Nothing holds a write lock on a
/// document here, because no text service ever asks for one.
extern "system" fn context_in_write_session(
    _this: *mut c_void,
    _client: u32,
    out: *mut i32,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    put(out, 0);
    S_OK
}

not_implemented!(context_request_edit, b"ITfContext::RequestEditSession");
not_implemented!(context_get_selection, b"ITfContext::GetSelection");
not_implemented!(context_set_selection, b"ITfContext::SetSelection");
not_implemented!(context_get_start, b"ITfContext::GetStart");
not_implemented!(context_get_end, b"ITfContext::GetEnd");
not_implemented!(context_active_view, b"ITfContext::GetActiveView");
not_implemented!(context_enum_views, b"ITfContext::EnumViews");
not_implemented!(context_status, b"ITfContext::GetStatus");
not_implemented!(context_property, b"ITfContext::GetProperty");
not_implemented!(context_app_property, b"ITfContext::GetAppProperty");
not_implemented!(context_track, b"ITfContext::TrackProperties");
not_implemented!(context_enum_properties, b"ITfContext::EnumProperties");
not_implemented!(context_range_backup, b"ITfContext::CreateRangeBackup");

static CONTEXT_VTABLE: VTable<18> = VTable([
    context_query as *const (),
    context_add_ref as *const (),
    context_release as *const (),
    context_request_edit as *const (),
    context_in_write_session as *const (),
    context_get_selection as *const (),
    context_set_selection as *const (),
    context_get_start as *const (),
    context_get_end as *const (),
    context_active_view as *const (),
    context_enum_views as *const (),
    context_status as *const (),
    context_property as *const (),
    context_app_property as *const (),
    context_track as *const (),
    context_enum_properties as *const (),
    context_document_mgr as *const (),
    context_range_backup as *const (),
]);

fn new_context(
    owner: *mut DocumentMgr,
    client: u32,
    out: *mut *mut c_void,
    cookie: *mut u32,
) -> HResult {
    let Some(context) =
        try_box(Context { vtable: &CONTEXT_VTABLE, refs: AtomicU32::new(1), owner, client })
    else {
        record(b"a context(out of memory)", LEDGER_OTHER, 0);
        return E_OUTOFMEMORY;
    };
    // An edit cookie a program can tell from another's, and never
    // TF_INVALID_COOKIE: nothing here reads it back, because an edit
    // session is a text service's business.
    static NEXT: AtomicU32 = AtomicU32::new(1);
    put(cookie, NEXT.fetch_add(1, Ordering::Relaxed));
    put(out, context.cast());
    S_OK
}

// ---- The two enumerators ----

/// What an enumerator walks. Both hold their owner with a reference, so
/// the table they read stays alive while they do.
#[derive(Clone, Copy)]
enum Enumerated {
    Documents(*mut ThreadMgr),
    Contexts(*mut DocumentMgr),
}

#[repr(C)]
struct Enumerator {
    vtable: *const VTable<7>,
    refs: AtomicU32,
    over: Enumerated,
    at: Cell<usize>,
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
    // SAFETY: the caller's IID, and a live enumerator.
    let iid = unsafe { *riid };
    let over = unsafe { &*this.cast::<Enumerator>() }.over;
    let mine = match over {
        Enumerated::Documents(_) => IID_IENUMTFDOCUMENTMGRS,
        Enumerated::Contexts(_) => IID_IENUMTFCONTEXTS,
    };
    if iid == IID_IUNKNOWN || iid == mine {
        enum_add_ref(this);
        put(out, this);
        return S_OK;
    }
    record_iid("QI? an enumerator", &iid);
    E_NOINTERFACE
}

extern "system" fn enum_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live enumerator.
    unsafe { (*this.cast::<Enumerator>()).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

extern "system" fn enum_release(this: *mut c_void) -> u32 {
    let enumerator = this.cast::<Enumerator>();
    // SAFETY: a live enumerator.
    let left = unsafe { (*enumerator).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: the last reference is gone.
        unsafe {
            match (*enumerator).over {
                Enumerated::Documents(mgr) => thread_release(mgr.cast()),
                Enumerated::Contexts(doc) => doc_release(doc.cast()),
            };
            free_box(enumerator);
        }
    }
    left
}

/// The nth thing an enumerator walks, or null past the end. A document
/// manager's table has holes (a released one leaves its slot empty), so
/// walking it skips them.
fn nth(over: Enumerated, n: usize) -> *mut c_void {
    match over {
        Enumerated::Documents(mgr) => {
            // SAFETY: a live thread manager (the enumerator holds one).
            let docs = &unsafe { &*mgr }.docs;
            docs.iter()
                .filter_map(|slot| {
                    let doc = slot.get();
                    if doc.is_null() { None } else { Some(doc.cast::<c_void>()) }
                })
                .nth(n)
                .unwrap_or(ptr::null_mut())
        }
        Enumerated::Contexts(doc) => {
            // SAFETY: a live document manager.
            let fields = unsafe { &*doc };
            if n >= fields.pushed.get() {
                return ptr::null_mut();
            }
            fields.stack[n].get().cast::<c_void>()
        }
    }
}

extern "system" fn enum_next(
    this: *mut c_void,
    count: u32,
    out: *mut *mut c_void,
    fetched: *mut u32,
) -> HResult {
    if out.is_null() && count != 0 {
        return E_POINTER;
    }
    // SAFETY: a live enumerator.
    let enumerator = unsafe { &*this.cast::<Enumerator>() };
    let mut got = 0u32;
    while got < count {
        let at = enumerator.at.get();
        let item = nth(enumerator.over, at);
        if item.is_null() {
            break;
        }
        enumerator.at.set(at + 1);
        match enumerator.over {
            Enumerated::Documents(_) => doc_add_ref(item),
            Enumerated::Contexts(_) => context_add_ref(item),
        };
        // SAFETY: the caller's array, `count` long.
        unsafe { out.add(got as usize).write(item) };
        got += 1;
    }
    if !fetched.is_null() {
        put(fetched, got);
    }
    if got == count { S_OK } else { S_FALSE }
}

extern "system" fn enum_skip(this: *mut c_void, count: u32) -> HResult {
    // SAFETY: a live enumerator.
    let enumerator = unsafe { &*this.cast::<Enumerator>() };
    for _ in 0..count {
        let at = enumerator.at.get();
        if nth(enumerator.over, at).is_null() {
            return S_FALSE;
        }
        enumerator.at.set(at + 1);
    }
    S_OK
}

extern "system" fn enum_reset(this: *mut c_void) -> HResult {
    // SAFETY: a live enumerator.
    unsafe { &*this.cast::<Enumerator>() }.at.set(0);
    S_OK
}

extern "system" fn enum_clone(this: *mut c_void, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    // SAFETY: a live enumerator.
    let enumerator = unsafe { &*this.cast::<Enumerator>() };
    let hr = new_enumerator(enumerator.over, out);
    if hr == S_OK {
        // A clone starts where the original stands.
        // SAFETY: just created by `new_enumerator`.
        unsafe { &*(*out).cast::<Enumerator>() }.at.set(enumerator.at.get());
    }
    hr
}

static ENUM_VTABLE: VTable<7> = VTable([
    enum_query as *const (),
    enum_add_ref as *const (),
    enum_release as *const (),
    enum_clone as *const (),
    enum_next as *const (),
    enum_reset as *const (),
    enum_skip as *const (),
]);

fn new_enumerator(over: Enumerated, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let Some(enumerator) = try_box(Enumerator {
        vtable: &ENUM_VTABLE,
        refs: AtomicU32::new(1),
        over,
        at: Cell::new(0),
    }) else {
        record(b"an enumerator(out of memory)", LEDGER_OTHER, 0);
        return E_OUTOFMEMORY;
    };
    // The enumerator keeps what it walks alive.
    match over {
        Enumerated::Documents(mgr) => thread_add_ref(mgr.cast()),
        Enumerated::Contexts(doc) => doc_add_ref(doc.cast()),
    };
    put(out, enumerator.cast());
    S_OK
}
