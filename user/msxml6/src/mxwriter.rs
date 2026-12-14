//! MXXMLWriter 6.0: the SAX writer, which turns the calls a SAX source
//! makes into XML text. Word's start-up asks ole32 for this class
//! (ROADMAP OF), and the serialization is the contract: `msxml_test`
//! holds every rule below to what Windows' writer does, measured first.
//!
//! The writer keeps the document in a string and hands it over as a
//! BSTR, which is what Windows' does while nothing else is put in
//! `output`. An output of a program's own -- a stream -- is recorded and
//! refused: there is no encoder behind it yet, and a row saying so is
//! better than bytes in the wrong encoding.
//!
//! The rules, all measured:
//!
//! - startDocument writes the declaration unless omitXMLDeclaration is
//!   on: `<?xml version="1.0" encoding="UTF-16" standalone="no"?>` and
//!   CRLF. The encoding is named only while it is UTF-16, because the
//!   output is a UTF-16 buffer and naming another in it would be a lie;
//!   an empty encoding is ignored.
//! - Text escapes `&`, `<` and `>`; an attribute value escapes those and
//!   `"`. A tab stays as it is.
//! - An element closed with nothing in it is `<tag/>`.
//! - A prefix mapping writes nothing: the qname is used as the source
//!   gave it.
//! - With indent on, each child element goes on its own line with one
//!   tab per level, and an element holding text stays on its line.
//! - A comment and a processing instruction each end with CRLF. Between
//!   startCDATA and endCDATA text goes in `<![CDATA[...]]>` unescaped.
//! - endDocument does not close an element the source left open.

use alloc::string::String;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use crate::com::{get_ids_of_names, get_type_info, get_type_info_count, invoke};
use crate::{
    E_NOINTERFACE, E_OUTOFMEMORY, E_POINTER, Guid, HResult, IID_IUNKNOWN, S_OK, VTable, Variant,
    bstr, guid, not_implemented, put, record, record_iid, try_box,
};

/// A COM object, as the rest of the crate writes it.
type Obj = *mut c_void;

const VT_EMPTY: u16 = 0;
const VT_NULL: u16 = 1;
const VT_BSTR: u16 = 8;
const VARIANT_TRUE: i16 = -1;
const VARIANT_FALSE: i16 = 0;

/// CLSID_MXXMLWriter60 and the interfaces the writer answers (msxml2.h).
pub const CLSID_MXXMLWRITER60: Guid =
    guid(0x88d9_6a0f, 0xf192, 0x11d4, [0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5]);
const IID_IMXWRITER: Guid =
    guid(0x4d7f_f4ba, 0x1565, 0x4ea8, [0x94, 0xe1, 0x6e, 0x72, 0x4a, 0x46, 0xf9, 0x8d]);
const IID_IDISPATCH: Guid = guid(0x0002_0400, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_ISAXCONTENTHANDLER: Guid =
    guid(0x1545_cdfa, 0x9e4e, 0x4497, [0xa8, 0xa4, 0x2b, 0xf7, 0xd0, 0x11, 0x2c, 0x44]);
const IID_ISAXERRORHANDLER: Guid =
    guid(0xa605_11c4, 0xccf5, 0x479e, [0x98, 0xa3, 0xdc, 0x8d, 0xc5, 0x45, 0xb7, 0xd0]);
const IID_ISAXDTDHANDLER: Guid =
    guid(0xe15c_1baf, 0xafb3, 0x4d60, [0x8c, 0x36, 0x19, 0xa8, 0xc4, 0x5d, 0xef, 0xed]);
const IID_ISAXLEXICALHANDLER: Guid =
    guid(0x7f85_d5f5, 0x47a8, 0x4497, [0xbd, 0xa5, 0x84, 0xba, 0x04, 0x81, 0x9e, 0xa6]);
const IID_ISAXDECLHANDLER: Guid =
    guid(0x8626_29ac, 0x771a, 0x47b2, [0x83, 0x37, 0x4e, 0x68, 0x43, 0xc1, 0xbe, 0x90]);
const IID_IVBSAXCONTENTHANDLER: Guid =
    guid(0x2ed7_290a, 0x4dd5, 0x4b46, [0xbb, 0x26, 0x4e, 0x41, 0x55, 0xe7, 0x7f, 0xaa]);

/// What has gone into the innermost element so far. Its start tag is
/// already finished -- the `>` is written as soon as the attributes are
/// done, which is what Windows' writer shows when a program reads the
/// output with an element still open -- so an element that closes with
/// nothing in it has that `>` turned into `/>`.
#[derive(PartialEq, Eq, Clone, Copy)]
enum Open {
    /// No element is open.
    No,
    /// Nothing has gone in it yet, so an end tag now makes it `<tag/>`.
    Empty,
    /// Something has gone in it: it ends with an end tag.
    Filled,
}

/// The writer. Its first word is IMXWriter's vtable; the six fields
/// after it are tear-off vtables, so a pointer to one of them is the
/// interface pointer a program holds and the writer is that address
/// minus the field's offset. One object, one IUnknown.
#[repr(C)]
pub struct Writer {
    vtable: *const VTable<24>,
    content: *const VTable<14>,
    lexical: *const VTable<10>,
    errors: *const VTable<6>,
    dtd: *const VTable<5>,
    decl: *const VTable<7>,
    vb_content: *const VTable<18>,
    refs: AtomicU32,
    /// The document so far.
    text: String,
    encoding: String,
    version: String,
    indent: bool,
    standalone: bool,
    omit_declaration: bool,
    byte_order_mark: bool,
    disable_escaping: bool,
    /// How deep the open elements are, and what the innermost one holds.
    depth: usize,
    open: Open,
    /// Whether the innermost element has had an element in it, which is
    /// what decides where an end tag goes while indenting.
    had_element: bool,
    in_cdata: bool,
    /// Set once the heap has refused: every call then answers
    /// E_OUTOFMEMORY rather than writing half a document.
    out_of_memory: bool,
}

/// The writer `this` belongs to, through a tear-off field or not.
///
/// # Safety
/// `this` is an interface pointer this DLL handed out.
unsafe fn writer_of(this: Obj) -> &'static mut Writer {
    // SAFETY: as the caller promises. The object is apartment-threaded
    // (it refuses IMarshal), so one thread uses it at a time.
    unsafe { &mut *this.cast::<Writer>() }
}

/// Appends `s`, or records that the heap refused.
fn add(w: &mut Writer, s: &str) -> bool {
    if w.out_of_memory {
        return false;
    }
    if w.text.try_reserve(s.len()).is_err() {
        record(b"MXXMLWriter(out of memory)", crate::LEDGER_OTHER, w.text.len() as u64);
        w.out_of_memory = true;
        return false;
    }
    w.text.push_str(s);
    true
}

/// Appends `s` with the characters XML cannot carry as themselves
/// replaced. An attribute value escapes the quote as well; inside a
/// CDATA section, and while the source has turned escaping off, nothing
/// is replaced.
fn add_escaped(w: &mut Writer, s: &str, attribute: bool) -> bool {
    if w.in_cdata || w.disable_escaping {
        return add(w, s);
    }
    for c in s.chars() {
        let escaped = match c {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' if attribute => "&quot;",
            _ => {
                let mut buf = [0u8; 4];
                if !add(w, c.encode_utf8(&mut buf)) {
                    return false;
                }
                continue;
            }
        };
        if !add(w, escaped) {
            return false;
        }
    }
    true
}

/// The caller's string, which SAX gives as a pointer and a length rather
/// than NUL-terminated. None when the heap refused.
fn text_of(s: *const u16, len: i32) -> Option<String> {
    let n = if len < 0 { 0 } else { len as usize };
    if s.is_null() || n == 0 {
        return Some(String::new());
    }
    // SAFETY: the caller's string, `n` units of it.
    let units = unsafe { core::slice::from_raw_parts(s, n) };
    let mut out = String::new();
    out.try_reserve(n).ok()?;
    for c in char::decode_utf16(units.iter().copied()) {
        out.push(c.unwrap_or('\u{fffd}'));
    }
    Some(out)
}

/// A new line and one tab per level, while indenting.
fn indent(w: &mut Writer) -> bool {
    if !w.indent {
        return true;
    }
    if !add(w, "\r\n") {
        return false;
    }
    for _ in 0..w.depth {
        if !add(w, "\t") {
            return false;
        }
    }
    true
}

// ---- IUnknown, shared by the object and its tear-offs ----

extern "system" fn writer_query(this: Obj, riid: *const Guid, out: *mut Obj) -> HResult {
    if out.is_null() || riid.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    // SAFETY: the caller's IID, and an interface pointer of ours.
    let iid = unsafe { *riid };
    // SAFETY: as above.
    let w = unsafe { writer_of(this) };
    let answer: Obj = if iid == IID_IUNKNOWN || iid == IID_IMXWRITER || iid == IID_IDISPATCH {
        ptr::from_mut(w).cast()
    } else if iid == IID_ISAXCONTENTHANDLER {
        ptr::from_ref(&w.content).cast_mut().cast()
    } else if iid == IID_ISAXLEXICALHANDLER {
        ptr::from_ref(&w.lexical).cast_mut().cast()
    } else if iid == IID_ISAXERRORHANDLER {
        ptr::from_ref(&w.errors).cast_mut().cast()
    } else if iid == IID_ISAXDTDHANDLER {
        ptr::from_ref(&w.dtd).cast_mut().cast()
    } else if iid == IID_ISAXDECLHANDLER {
        ptr::from_ref(&w.decl).cast_mut().cast()
    } else if iid == IID_IVBSAXCONTENTHANDLER {
        ptr::from_ref(&w.vb_content).cast_mut().cast()
    } else {
        record_iid("QI? MXXMLWriter", &iid);
        return E_NOINTERFACE;
    };
    w.refs.fetch_add(1, Ordering::Relaxed);
    put(out, answer);
    S_OK
}

extern "system" fn writer_add_ref(this: Obj) -> u32 {
    // SAFETY: an interface pointer of ours.
    unsafe { writer_of(this) }.refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn writer_release(this: Obj) -> u32 {
    // SAFETY: an interface pointer of ours.
    let w = unsafe { writer_of(this) };
    let left = w.refs.fetch_sub(1, Ordering::Release) - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: the last reference is gone, and the object came from
        // `try_box`.
        unsafe { crate::free_box(ptr::from_mut(w)) };
    }
    left
}

/// The IUnknown of a tear-off: `this` is the address of one of the
/// writer's vtable fields, so the object is that address minus the
/// field's offset.
macro_rules! tear_off {
    ($field:ident, $owner:ident, $query:ident, $add_ref:ident, $release:ident) => {
        fn $owner(this: Obj) -> Obj {
            // SAFETY: `this` is the address of the writer's `$field`,
            // which only `writer_query` hands out.
            unsafe { this.byte_sub(core::mem::offset_of!(Writer, $field)) }
        }
        extern "system" fn $query(this: Obj, riid: *const Guid, out: *mut Obj) -> HResult {
            writer_query($owner(this), riid, out)
        }
        extern "system" fn $add_ref(this: Obj) -> u32 {
            writer_add_ref($owner(this))
        }
        extern "system" fn $release(this: Obj) -> u32 {
            writer_release($owner(this))
        }
    };
}

tear_off!(content, content_owner, content_query, content_add_ref, content_release);
tear_off!(lexical, lexical_owner, lexical_query, lexical_add_ref, lexical_release);
tear_off!(errors, errors_owner, errors_query, errors_add_ref, errors_release);
tear_off!(dtd, dtd_owner, dtd_query, dtd_add_ref, dtd_release);
tear_off!(decl, decl_owner, decl_query, decl_add_ref, decl_release);
tear_off!(vb_content, vb_owner, vb_query, vb_add_ref, vb_release);

// ---- IMXWriter ----

/// put_output: an empty VARIANT empties the buffer, which is how a
/// program reuses a writer. Anything else is an output of the program's
/// own -- a stream -- and gala has no encoder to write into one.
extern "system" fn put_output(this: Obj, value: Variant) -> HResult {
    // SAFETY: an interface pointer of ours.
    let w = unsafe { writer_of(this) };
    if value.vt == VT_EMPTY || value.vt == VT_NULL {
        w.text = String::new();
        w.depth = 0;
        w.open = Open::No;
        w.had_element = false;
        w.in_cdata = false;
        w.out_of_memory = false;
        return S_OK;
    }
    record(
        b"IMXWriter::put_output(an output of its own)",
        crate::LEDGER_UNSUPPORTED,
        u64::from(value.vt),
    );
    crate::E_NOTIMPL
}

extern "system" fn get_output(this: Obj, out: *mut Variant) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: an interface pointer of ours.
    let w = unsafe { writer_of(this) };
    let text = bstr(&w.text);
    if text.is_null() && !w.text.is_empty() {
        return E_OUTOFMEMORY;
    }
    put(out, Variant { vt: VT_BSTR, reserved: [0; 3], value: [text as usize, 0] });
    S_OK
}

/// A string property: stored as it came, and handed back as a BSTR.
macro_rules! text_property {
    ($put:ident, $get:ident, $field:ident, $ignore_empty:expr) => {
        extern "system" fn $put(this: Obj, value: crate::Bstr) -> HResult {
            // SAFETY: an interface pointer of ours.
            let w = unsafe { writer_of(this) };
            let Some(text) = crate::text(value) else {
                // A NULL string is no change, as an empty one is.
                return S_OK;
            };
            if $ignore_empty && text.is_empty() {
                return S_OK;
            }
            w.$field = text;
            S_OK
        }
        extern "system" fn $get(this: Obj, out: *mut crate::Bstr) -> HResult {
            if out.is_null() {
                return E_POINTER;
            }
            // SAFETY: an interface pointer of ours.
            let w = unsafe { writer_of(this) };
            let text = bstr(&w.$field);
            if text.is_null() && !w.$field.is_empty() {
                return E_OUTOFMEMORY;
            }
            put(out, text);
            S_OK
        }
    };
}

text_property!(put_encoding, get_encoding, encoding, true);
text_property!(put_version, get_version, version, true);

/// A flag property (VARIANT_BOOL).
macro_rules! flag_property {
    ($put:ident, $get:ident, $field:ident) => {
        extern "system" fn $put(this: Obj, value: i16) -> HResult {
            // SAFETY: an interface pointer of ours.
            unsafe { writer_of(this) }.$field = value != VARIANT_FALSE;
            S_OK
        }
        extern "system" fn $get(this: Obj, out: *mut i16) -> HResult {
            if out.is_null() {
                return E_POINTER;
            }
            // SAFETY: an interface pointer of ours.
            let on = unsafe { writer_of(this) }.$field;
            put(out, if on { VARIANT_TRUE } else { VARIANT_FALSE });
            S_OK
        }
    };
}

flag_property!(put_byte_order_mark, get_byte_order_mark, byte_order_mark);
flag_property!(put_indent, get_indent, indent);
flag_property!(put_standalone, get_standalone, standalone);
flag_property!(put_omit_declaration, get_omit_declaration, omit_declaration);
flag_property!(put_disable_escaping, get_disable_escaping, disable_escaping);

/// flush: there is nothing behind the buffer to flush it to.
extern "system" fn flush(_this: Obj) -> HResult {
    S_OK
}

static WRITER_VTABLE: VTable<24> = VTable([
    writer_query as *const (),
    writer_add_ref as *const (),
    writer_release as *const (),
    get_type_info_count as *const (),
    get_type_info as *const (),
    get_ids_of_names as *const (),
    invoke as *const (),
    put_output as *const (),
    get_output as *const (),
    put_encoding as *const (),
    get_encoding as *const (),
    put_byte_order_mark as *const (),
    get_byte_order_mark as *const (),
    put_indent as *const (),
    get_indent as *const (),
    put_standalone as *const (),
    get_standalone as *const (),
    put_omit_declaration as *const (),
    get_omit_declaration as *const (),
    put_version as *const (),
    get_version as *const (),
    put_disable_escaping as *const (),
    get_disable_escaping as *const (),
    flush as *const (),
]);

// ---- ISAXContentHandler ----

extern "system" fn put_document_locator(_this: Obj, _locator: Obj) -> HResult {
    S_OK
}

extern "system" fn start_document(this: Obj) -> HResult {
    // SAFETY: a tear-off pointer of ours.
    let w = unsafe { writer_of(content_owner(this)) };
    if w.omit_declaration {
        return S_OK;
    }
    let version = core::mem::take(&mut w.version);
    let ok = add(w, "<?xml version=\"") && add(w, &version) && add(w, "\"");
    w.version = version;
    if !ok {
        return E_OUTOFMEMORY;
    }
    // The encoding is named only while the output is what it says it
    // is: the buffer is UTF-16.
    if w.encoding.eq_ignore_ascii_case("UTF-16") {
        let encoding = core::mem::take(&mut w.encoding);
        let named = add(w, " encoding=\"") && add(w, &encoding) && add(w, "\"");
        w.encoding = encoding;
        if !named {
            return E_OUTOFMEMORY;
        }
    }
    let standalone =
        if w.standalone { " standalone=\"yes\"?>\r\n" } else { " standalone=\"no\"?>\r\n" };
    if !add(w, standalone) {
        return E_OUTOFMEMORY;
    }
    S_OK
}

/// endDocument: nothing. An element the source never closed stays open,
/// as it does in Windows' writer (measured).
extern "system" fn end_document(_this: Obj) -> HResult {
    S_OK
}

/// A prefix mapping writes nothing: the qname carries the prefix, and a
/// source that wants an xmlns attribute passes one (measured).
extern "system" fn start_prefix_mapping(
    _this: Obj,
    _prefix: *const u16,
    _prefix_len: i32,
    _uri: *const u16,
    _uri_len: i32,
) -> HResult {
    S_OK
}

extern "system" fn end_prefix_mapping(_this: Obj, _prefix: *const u16, _len: i32) -> HResult {
    S_OK
}

/// The attributes a source hands over: ISAXAttributes' getLength,
/// getQName and getValue (msxml2.h's slots 3, 6 and 13).
fn write_attributes(w: &mut Writer, attributes: Obj) -> bool {
    if attributes.is_null() {
        return true;
    }
    // SAFETY: the caller's ISAXAttributes.
    let count = unsafe {
        let vtable = *attributes.cast::<*const usize>();
        let length: extern "system" fn(Obj, *mut i32) -> HResult =
            core::mem::transmute(*vtable.add(3));
        let mut n = 0i32;
        if length(attributes, &raw mut n) != S_OK { 0 } else { n }
    };
    for i in 0..count {
        // SAFETY: as above, for an index the source said it has.
        let (name, value) = unsafe {
            let vtable = *attributes.cast::<*const usize>();
            let get: extern "system" fn(Obj, i32, *mut *const u16, *mut i32) -> HResult =
                core::mem::transmute(*vtable.add(6));
            let get_value: extern "system" fn(Obj, i32, *mut *const u16, *mut i32) -> HResult =
                core::mem::transmute(*vtable.add(13));
            let (mut n, mut n_len) = (ptr::null::<u16>(), 0i32);
            let (mut v, mut v_len) = (ptr::null::<u16>(), 0i32);
            if get(attributes, i, &raw mut n, &raw mut n_len) != S_OK
                || get_value(attributes, i, &raw mut v, &raw mut v_len) != S_OK
            {
                record(b"ISAXAttributes(the source would not say)", crate::LEDGER_OTHER, i as u64);
                return true;
            }
            (text_of(n, n_len), text_of(v, v_len))
        };
        let (Some(name), Some(value)) = (name, value) else {
            return false;
        };
        if !(add(w, " ") && add(w, &name) && add(w, "=\"")) {
            return false;
        }
        if !add_escaped(w, &value, true) {
            return false;
        }
        if !add(w, "\"") {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
extern "system" fn start_element(
    this: Obj,
    _uri: *const u16,
    _uri_len: i32,
    _local: *const u16,
    _local_len: i32,
    qname: *const u16,
    qname_len: i32,
    attributes: Obj,
) -> HResult {
    // SAFETY: a tear-off pointer of ours.
    let w = unsafe { writer_of(content_owner(this)) };
    let Some(name) = text_of(qname, qname_len) else {
        return E_OUTOFMEMORY;
    };
    // A start tag inside another one goes on its own line while
    // indenting; the one outside it is already finished.
    if w.depth > 0 && !indent(w) {
        return E_OUTOFMEMORY;
    }
    w.had_element = false;
    if !(add(w, "<") && add(w, &name)) {
        return E_OUTOFMEMORY;
    }
    if !write_attributes(w, attributes) {
        return E_OUTOFMEMORY;
    }
    if !add(w, ">") {
        return E_OUTOFMEMORY;
    }
    w.depth += 1;
    w.open = Open::Empty;
    S_OK
}

extern "system" fn end_element(
    this: Obj,
    _uri: *const u16,
    _uri_len: i32,
    _local: *const u16,
    _local_len: i32,
    qname: *const u16,
    qname_len: i32,
) -> HResult {
    // SAFETY: a tear-off pointer of ours.
    let w = unsafe { writer_of(content_owner(this)) };
    let Some(name) = text_of(qname, qname_len) else {
        return E_OUTOFMEMORY;
    };
    w.depth = w.depth.saturating_sub(1);
    if w.open == Open::Empty {
        // Nothing went in it: the `>` of its start tag becomes `/>`.
        w.open = Open::No;
        w.had_element = true;
        if w.text.pop() != Some('>') {
            // Only reachable if the heap refused mid-tag, and then the
            // document is already lost.
            return E_OUTOFMEMORY;
        }
        return if add(w, "/>") { S_OK } else { E_OUTOFMEMORY };
    }
    // An element with elements in it has its end tag on its own line.
    if w.had_element && !indent(w) {
        return E_OUTOFMEMORY;
    }
    w.had_element = true;
    w.open = Open::No;
    if add(w, "</") && add(w, &name) && add(w, ">") { S_OK } else { E_OUTOFMEMORY }
}

extern "system" fn characters(this: Obj, text: *const u16, len: i32) -> HResult {
    // SAFETY: a tear-off pointer of ours.
    let w = unsafe { writer_of(content_owner(this)) };
    let Some(s) = text_of(text, len) else {
        return E_OUTOFMEMORY;
    };
    if w.open == Open::Empty {
        w.open = Open::Filled;
    }
    w.had_element = false;
    if add_escaped(w, &s, false) { S_OK } else { E_OUTOFMEMORY }
}

extern "system" fn ignorable_whitespace(this: Obj, text: *const u16, len: i32) -> HResult {
    characters(this, text, len)
}

extern "system" fn processing_instruction(
    this: Obj,
    target: *const u16,
    target_len: i32,
    data: *const u16,
    data_len: i32,
) -> HResult {
    // SAFETY: a tear-off pointer of ours.
    let w = unsafe { writer_of(content_owner(this)) };
    let (Some(target), Some(data)) = (text_of(target, target_len), text_of(data, data_len)) else {
        return E_OUTOFMEMORY;
    };
    if w.open == Open::Empty {
        w.open = Open::Filled;
    }
    let ok = add(w, "<?")
        && add(w, &target)
        && (data.is_empty() || (add(w, " ") && add(w, &data)))
        && add(w, "?>\r\n");
    if ok { S_OK } else { E_OUTOFMEMORY }
}

extern "system" fn skipped_entity(_this: Obj, _name: *const u16, _len: i32) -> HResult {
    not_implemented(b"ISAXContentHandler::skippedEntity")
}

static CONTENT_VTABLE: VTable<14> = VTable([
    content_query as *const (),
    content_add_ref as *const (),
    content_release as *const (),
    put_document_locator as *const (),
    start_document as *const (),
    end_document as *const (),
    start_prefix_mapping as *const (),
    end_prefix_mapping as *const (),
    start_element as *const (),
    end_element as *const (),
    characters as *const (),
    ignorable_whitespace as *const (),
    processing_instruction as *const (),
    skipped_entity as *const (),
]);

// ---- ISAXLexicalHandler ----

extern "system" fn start_cdata(this: Obj) -> HResult {
    // SAFETY: a tear-off pointer of ours.
    let w = unsafe { writer_of(lexical_owner(this)) };
    if w.open == Open::Empty {
        w.open = Open::Filled;
    }
    w.in_cdata = true;
    if add(w, "<![CDATA[") { S_OK } else { E_OUTOFMEMORY }
}

extern "system" fn end_cdata(this: Obj) -> HResult {
    // SAFETY: a tear-off pointer of ours.
    let w = unsafe { writer_of(lexical_owner(this)) };
    w.in_cdata = false;
    if add(w, "]]>") { S_OK } else { E_OUTOFMEMORY }
}

extern "system" fn comment(this: Obj, text: *const u16, len: i32) -> HResult {
    // SAFETY: a tear-off pointer of ours.
    let w = unsafe { writer_of(lexical_owner(this)) };
    let Some(s) = text_of(text, len) else {
        return E_OUTOFMEMORY;
    };
    if w.open == Open::Empty {
        w.open = Open::Filled;
    }
    if add(w, "<!--") && add(w, &s) && add(w, "-->\r\n") { S_OK } else { E_OUTOFMEMORY }
}

extern "system" fn start_dtd(
    _this: Obj,
    _name: *const u16,
    _name_len: i32,
    _public: *const u16,
    _public_len: i32,
    _system: *const u16,
    _system_len: i32,
) -> HResult {
    not_implemented(b"ISAXLexicalHandler::startDTD")
}

extern "system" fn lexical_nothing(_this: Obj) -> HResult {
    S_OK
}

extern "system" fn start_entity(_this: Obj, _name: *const u16, _len: i32) -> HResult {
    not_implemented(b"ISAXLexicalHandler::startEntity")
}

extern "system" fn end_entity(_this: Obj, _name: *const u16, _len: i32) -> HResult {
    not_implemented(b"ISAXLexicalHandler::endEntity")
}

static LEXICAL_VTABLE: VTable<10> = VTable([
    lexical_query as *const (),
    lexical_add_ref as *const (),
    lexical_release as *const (),
    start_dtd as *const (),
    lexical_nothing as *const (),
    start_entity as *const (),
    end_entity as *const (),
    start_cdata as *const (),
    end_cdata as *const (),
    comment as *const (),
]);

// ---- The handlers a writer is given but has nothing to do with ----

extern "system" fn error_reported(
    _this: Obj,
    _locator: Obj,
    message: *const u16,
    code: HResult,
) -> HResult {
    // A source's own error, which the writer only hears about: the text
    // is the one thing worth keeping.
    match crate::text(message) {
        Some(text) => crate::record_head(
            "ISAXErrorHandler::error",
            &text,
            crate::LEDGER_OTHER,
            code as u32 as u64,
        ),
        None => record(b"ISAXErrorHandler::error", crate::LEDGER_OTHER, code as u32 as u64),
    }
    S_OK
}

static ERRORS_VTABLE: VTable<6> = VTable([
    errors_query as *const (),
    errors_add_ref as *const (),
    errors_release as *const (),
    error_reported as *const (),
    error_reported as *const (),
    error_reported as *const (),
]);

extern "system" fn notation_decl(
    _this: Obj,
    _name: *const u16,
    _name_len: i32,
    _public: *const u16,
    _public_len: i32,
    _system: *const u16,
    _system_len: i32,
) -> HResult {
    not_implemented(b"ISAXDTDHandler::notationDecl")
}

#[allow(clippy::too_many_arguments)]
extern "system" fn unparsed_entity_decl(
    _this: Obj,
    _name: *const u16,
    _name_len: i32,
    _public: *const u16,
    _public_len: i32,
    _system: *const u16,
    _system_len: i32,
    _notation: *const u16,
    _notation_len: i32,
) -> HResult {
    not_implemented(b"ISAXDTDHandler::unparsedEntityDecl")
}

static DTD_VTABLE: VTable<5> = VTable([
    dtd_query as *const (),
    dtd_add_ref as *const (),
    dtd_release as *const (),
    notation_decl as *const (),
    unparsed_entity_decl as *const (),
]);

extern "system" fn declared(_this: Obj) -> HResult {
    not_implemented(b"ISAXDeclHandler(a declaration)")
}

static DECL_VTABLE: VTable<7> = VTable([
    decl_query as *const (),
    decl_add_ref as *const (),
    decl_release as *const (),
    declared as *const (),
    declared as *const (),
    declared as *const (),
    declared as *const (),
]);

/// IVBSAXContentHandler: the same calls with BSTRs, for a program that
/// drives SAX through IDispatch. gala answers the interface, because
/// Windows' writer does, and records a call to it: nothing has needed
/// one yet (a C or C++ program uses ISAXContentHandler).
extern "system" fn vb_not_implemented(_this: Obj) -> HResult {
    not_implemented(b"IVBSAXContentHandler(a call)")
}

static VB_CONTENT_VTABLE: VTable<18> = VTable([
    vb_query as *const (),
    vb_add_ref as *const (),
    vb_release as *const (),
    get_type_info_count as *const (),
    get_type_info as *const (),
    get_ids_of_names as *const (),
    invoke as *const (),
    vb_not_implemented as *const (),
    vb_not_implemented as *const (),
    vb_not_implemented as *const (),
    vb_not_implemented as *const (),
    vb_not_implemented as *const (),
    vb_not_implemented as *const (),
    vb_not_implemented as *const (),
    vb_not_implemented as *const (),
    vb_not_implemented as *const (),
    vb_not_implemented as *const (),
    vb_not_implemented as *const (),
]);

/// A new writer, asked for the interface the caller wants. Each
/// creation is its own writer, as Windows' class object makes one.
pub fn new_writer(riid: *const Guid, out: *mut Obj) -> HResult {
    if riid.is_null() {
        return E_POINTER;
    }
    let mut encoding = String::new();
    let mut version = String::new();
    if encoding.try_reserve(6).is_err() || version.try_reserve(3).is_err() {
        return E_OUTOFMEMORY;
    }
    encoding.push_str("UTF-16");
    version.push_str("1.0");
    let Some(writer) = try_box(Writer {
        vtable: &WRITER_VTABLE,
        content: &CONTENT_VTABLE,
        lexical: &LEXICAL_VTABLE,
        errors: &ERRORS_VTABLE,
        dtd: &DTD_VTABLE,
        decl: &DECL_VTABLE,
        vb_content: &VB_CONTENT_VTABLE,
        refs: AtomicU32::new(1),
        text: String::new(),
        encoding,
        version,
        indent: false,
        standalone: false,
        omit_declaration: false,
        // Windows' writer starts with the mark on, and it matters only
        // for an output of the program's own.
        byte_order_mark: true,
        disable_escaping: false,
        depth: 0,
        open: Open::No,
        had_element: false,
        in_cdata: false,
        out_of_memory: false,
    }) else {
        record(b"MXXMLWriter(out of memory)", crate::LEDGER_OTHER, 0);
        return E_OUTOFMEMORY;
    };
    record(b"MXXMLWriter(created)", crate::LEDGER_REACHED, 0);
    let hr = writer_query(writer.cast(), riid, out);
    writer_release(writer.cast());
    hr
}
