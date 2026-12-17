//! SAXXMLReader 6.0: MSXML's SAX reader, the class Excel asks ole32 for
//! as soon as it has read the relationships of the workbook it was given
//! (ROADMAP OF), and whose refusal it does not catch. The reader drives
//! gala's XML scanner (`gala_xml::Scan`, the same character rules the
//! DOM and galapkg read with) and hands each node to the handlers a
//! program has put in it.
//!
//! Every rule below was measured on Windows first (`msxml_test`'s
//! `sax`):
//!
//! - A fresh reader has no handlers (S_OK and NULL), its base URL is the
//!   empty string, and `getContentHandler` gives back the very pointer
//!   that was put in it. `putContentHandler(NULL)` is S_OK, and a parse
//!   with no content handler is S_OK in silence -- not even
//!   `putDocumentLocator` is called.
//! - The features a reader starts with: `namespaces` and
//!   `namespace-prefixes` on, `prohibit-dtd` on,
//!   `lexical-handler/parameter-entities` on, and the external-entity,
//!   `exhaustive-errors`, `schema-validation`, `use-schema-location` and
//!   `server-http-request` ones off. A feature nobody knows is
//!   E_INVALIDARG and the output is left alone. Turning `namespaces`
//!   off is E_FAIL -- MSXML 6 refuses it, and so does this.
//! - The order of the callbacks: `putDocumentLocator`, then
//!   `startDocument` (after the XML declaration, which is never reported
//!   as a processing instruction), the content, then `endDocument`.
//!   `startPrefixMapping` comes before the `startElement` that declares
//!   the prefix and `endPrefixMapping` after its `endElement`, both in
//!   the order the declarations are written. An empty element is a
//!   `startElement` followed at once by an `endElement`. CDATA text
//!   comes through `characters` between `startCDATA` and `endCDATA`;
//!   `ignorableWhitespace` is never called (there is no content model to
//!   make white space ignorable); and the white space outside the root
//!   element is not reported at all.
//! - The locator's line is counted from 1 and its column from 0, and
//!   both point just past the node that was handed over.
//! - The attributes of a start tag: the ordinary ones in document order
//!   and then the namespace declarations, each of those with the URI
//!   `http://www.w3.org/2000/xmlns/`, an **empty** local name and the
//!   namespace it binds as its value. `xml:lang` resolves to the XML
//!   namespace. Every attribute's type is `CDATA`. An index past the end
//!   or below zero is E_INVALIDARG with the pointer set to NULL and the
//!   length to 0, and a name that is not there is E_INVALIDARG. With
//!   `namespace-prefixes` off the declarations leave the list.
//! - A document that is not well formed ends in `fatalError` and `parse`
//!   answers the same code; no `endDocument` follows. The codes are
//!   MSXML's own, measured one by one and mapped from the scanner's
//!   reasons in [`code_for`]; the message is gala's, because Windows'
//!   wording is Microsoft's.
//!
//! A namespace is one string for the whole parse, handed out at the same
//! address every time an attribute is in it, because that is what
//! Windows' reader does: the XML namespace of a declaration is a
//! constant inside msxml6.dll's own image, and every declaration in a
//! document is given that one address (measured). Nothing in SAX says
//! it must be, but a handler is free to have noticed.
//!
//! Two differences from Windows, each measured and each named here
//! rather than imitated:
//!
//! - Windows cuts a run of character data at every entity or character
//!   reference, and brackets a named entity's expansion with
//!   `startEntity`/`endEntity`; it also ends a run where it turned a
//!   two-character line ending into one. This reader hands each run
//!   over whole, with the references already replaced and the line
//!   endings already normalized by the scanner, and calls neither. A
//!   bare line feed ends a run on neither side: the two agree on every
//!   document that has none of the three. SAX lets a reader cut a run
//!   where it likes -- a handler has to join them -- so the difference
//!   is in what a handler is called with, not in what it can conclude;
//!   the ledger says when a document held a reference or a
//!   two-character line ending at all.
//! - `prohibit-dtd` cannot be turned off: gala's scanner reads no
//!   document type declarations, so saying it could would be a lie. The
//!   attempt is E_FAIL and a ledger row, where Windows answers S_OK.

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use gala_xml::{Event, Reason, Scan, XMLNS_NS};

use crate::{
    E_FAIL, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, Guid, HResult,
    IID_IUNKNOWN, LEDGER_NOT_IMPLEMENTED, LEDGER_OTHER, LEDGER_REACHED, LEDGER_UNSUPPORTED, S_OK,
    VARIANT_FALSE, VARIANT_TRUE, VT_BSTR, VT_DISPATCH, VT_EMPTY, VT_I2, VT_I4, VT_INT, VT_NULL,
    VT_UI4, VT_UINT, VT_UNKNOWN, VTable, Variant, guid, put, record, record_iid, text, try_box,
};

/// A COM object, as the rest of the crate writes it.
type Obj = *mut c_void;

pub const CLSID_SAXXMLREADER60: Guid =
    guid(0x88d9_6a0c, 0xf192, 0x11d4, [0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5]);
const IID_ISAXXMLREADER: Guid =
    guid(0xa4f9_6ed0, 0xf829, 0x476e, [0x81, 0xc0, 0xcd, 0xc7, 0xbd, 0x2a, 0x08, 0x02]);
const IID_IVBSAXXMLREADER: Guid =
    guid(0x8c03_3caa, 0x6cd6, 0x4f73, [0xb7, 0x28, 0x45, 0x31, 0xaf, 0x74, 0x94, 0x5f]);
const IID_ISAXLOCATOR: Guid =
    guid(0x9b7e_472a, 0x0de4, 0x4640, [0xbf, 0xf3, 0x84, 0xd3, 0x8a, 0x05, 0x1c, 0x31]);
const IID_ISAXATTRIBUTES: Guid =
    guid(0xf078_abe1, 0x45d2, 0x4832, [0x91, 0xea, 0x44, 0x66, 0xce, 0x2f, 0x25, 0xc9]);
const IID_ISTREAM: Guid = guid(0x0000_000c, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_IDISPATCH: Guid = guid(0x0002_0400, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);

/// ISAXContentHandler's slots.
const PUT_DOCUMENT_LOCATOR: usize = 3;
const START_DOCUMENT: usize = 4;
const END_DOCUMENT: usize = 5;
const START_PREFIX_MAPPING: usize = 6;
const END_PREFIX_MAPPING: usize = 7;
const START_ELEMENT: usize = 8;
const END_ELEMENT: usize = 9;
const CHARACTERS: usize = 10;
const PROCESSING_INSTRUCTION: usize = 12;

/// ISAXLexicalHandler's slots.
const START_CDATA: usize = 7;
const END_CDATA: usize = 8;
const COMMENT: usize = 9;

/// ISAXErrorHandler's fatalError.
const FATAL_ERROR: usize = 4;

/// IStream's Read.
const STREAM_READ: usize = 3;

/// The codes MSXML answers a malformed document with, measured one per
/// reason the scanner has (`msxml_test`'s `sax`). MSXML groups two of
/// the scanner's reasons -- no root element and a second one -- under
/// the single "a document must contain exactly one root element", and
/// splits one of them: the scanner says `Name` both for a name that is
/// not there (`<a><<b/></a>`) and for a tag the text ends inside of
/// (`<`), where MSXML answers its general code for the first and its
/// input-end code for the second, so `at_end` tells them apart.
fn code_for(reason: Reason, at_end: bool) -> HResult {
    let code: u32 = match reason {
        Reason::InputEnd => 0xc00c_ee01,
        Reason::Name if at_end => 0xc00c_ee01,
        Reason::Name => 0xc00c_ee61,
        Reason::Whitespace => 0xc00c_ee21,
        Reason::Semicolon => 0xc00c_ee22,
        Reason::Quote => 0xc00c_ee24,
        Reason::Equal => 0xc00c_ee25,
        Reason::LessThan => 0xc00c_ee26,
        Reason::CdSect => 0xc00c_ee2e,
        Reason::Comment => 0xc00c_ee2f,
        Reason::NoRoot | Reason::RootElement => 0xc00c_ee3a,
        Reason::ElementMatch => 0xc00c_ee3b,
        Reason::UniqueAttribute => 0xc00c_ee3c,
        Reason::XmlDecl => 0xc00c_ee3d,
        Reason::UndeclaredEntity => 0xc00c_ee47,
        Reason::Pi => 0xc00c_ee4a,
        Reason::Dtd => 0xc00c_ee4e,
        Reason::UndeclaredPrefix => 0xc00c_ee65,
        Reason::EmptyUri => 0xc00c_ee66,
        // The encoding reasons reach a reader only through a stream,
        // and MSXML's codes for them are MX_E_ENCODING (0xc00ce200) and
        // MX_E_ENCODINGSIGNATURE (0xc00ce201).
        Reason::Encoding => 0xc00c_e200,
        Reason::EncodingSignature => 0xc00c_e201,
        // Everything the grammar refuses with nothing more precise to
        // say, and gala's own depth limit.
        Reason::Syntax | Reason::NoStartTag | Reason::MaxDepth => 0xc00c_ee61,
    };
    code as i32
}

/// The feature names a reader knows, and whether it starts on. The
/// order is the order `getFeature` is answered from; a name that is not
/// here is E_INVALIDARG.
const FEATURES: [(&str, bool); 10] = [
    ("http://xml.org/sax/features/namespaces", true),
    ("http://xml.org/sax/features/namespace-prefixes", true),
    ("http://xml.org/sax/features/external-general-entities", false),
    ("http://xml.org/sax/features/external-parameter-entities", false),
    ("http://xml.org/sax/features/lexical-handler/parameter-entities", true),
    ("exhaustive-errors", false),
    ("schema-validation", false),
    ("prohibit-dtd", true),
    ("use-schema-location", false),
    ("server-http-request", false),
];

const F_NAMESPACES: usize = 0;
const F_NAMESPACE_PREFIXES: usize = 1;
const F_PROHIBIT_DTD: usize = 7;

/// One attribute as a handler reads it: four UTF-16 runs, handed out as
/// a pointer and a length and alive for as long as the start tag's
/// callback is.
struct Attr {
    /// Which of the parse's namespace strings this attribute is in: an
    /// index into [`Reader::names`], not a copy of its own, so that an
    /// attribute named twice in one namespace is handed the same
    /// pointer both times (see the module's note on names).
    uri: usize,
    local: Vec<u16>,
    qname: Vec<u16>,
    value: Vec<u16>,
}

/// An element the reader is inside: what its `endElement` is called
/// with, and the prefixes its start tag declared (to end their mappings
/// in the order they were declared).
struct OpenElement {
    uri: String,
    local: String,
    qname: String,
    prefixes: Vec<String>,
}

/// The reader. Its first word is ISAXXMLReader's vtable; the two fields
/// after it are tear-off vtables for the locator and the attribute list
/// handed to the handlers, so a pointer to one of them is the interface
/// pointer a handler holds and the reader is that address minus the
/// field's offset. One object, one IUnknown -- the locator and the
/// attributes are the reader itself, which is why they say what the
/// reader last read.
#[repr(C)]
pub struct Reader {
    vtable: *const VTable<21>,
    locator: *const VTable<7>,
    attributes: *const VTable<16>,
    refs: AtomicU32,
    /// The handlers a program has put in, each holding a reference.
    content: Obj,
    errors: Obj,
    lexical: Obj,
    dtd: Obj,
    decl: Obj,
    resolver: Obj,
    /// The schema declaration handler, and the schema collection: both
    /// properties, both kept and neither consulted (nothing here
    /// validates), each recorded when it is put in.
    schema_handler: Obj,
    schemas: Obj,
    /// `charset`, and the three `xmldecl-` properties, which a program
    /// reads the declaration of the document just parsed out of.
    charset: String,
    decl_version: String,
    decl_encoding: String,
    decl_standalone: String,
    /// `max-element-depth` and `max-xml-size`, kept and answered; the
    /// scanner's own depth limit (`gala_xml::MAX_DEPTH`) is what
    /// actually stops a document.
    max_depth: i32,
    max_size: i32,
    base_url: String,
    secure_base_url: String,
    features: [bool; 10],
    /// Where the scan has got to, as the locator reports it: the line
    /// counted from 1, the column from 0.
    line: u32,
    column: u32,
    /// The start tag the handler is being told about.
    attrs: Vec<Attr>,
    /// Every namespace this parse has named, each once. Windows' reader
    /// hands the same pointer back for a namespace it has already
    /// named -- the XML namespace of a declaration is a constant inside
    /// msxml6.dll's own image, the same address for every declaration
    /// in a document (measured) -- so a handler that tells two
    /// namespaces apart by the pointer it was given sees here what it
    /// sees there. Emptied at the start of each parse.
    names: Vec<Vec<u16>>,
}

/// The empty string the locator hands out for a public and a system id,
/// and the type every attribute has.
static EMPTY: [u16; 1] = [0];
static CDATA: [u16; 6] = [b'C' as u16, b'D' as u16, b'A' as u16, b'T' as u16, b'A' as u16, 0];

/// The reader `this` belongs to.
///
/// # Safety
/// `this` is an interface pointer this DLL handed out for the reader
/// itself (not a tear-off).
unsafe fn reader_of(this: Obj) -> &'static mut Reader {
    // SAFETY: as the caller promises. The object is apartment-threaded,
    // so one thread uses it at a time.
    unsafe { &mut *this.cast::<Reader>() }
}

/// `s` as UTF-16, or None when the heap refuses.
fn wide(s: &str) -> Option<Vec<u16>> {
    let mut v: Vec<u16> = Vec::new();
    v.try_reserve(s.len() + 1).ok()?;
    v.extend(s.encode_utf16());
    v.push(0);
    Some(v)
}

/// The index of `ns` among the parse's namespace strings, adding it if
/// this is the first time the document names it.
fn intern(rp: *mut Reader, ns: &str) -> Option<usize> {
    // SAFETY: the reader is alive and no call of ours is in flight;
    // this runs while a start tag is being built, before the handler is
    // called about it.
    let names = unsafe { &mut (*rp).names };
    if let Some(i) = names.iter().position(|n| n.len() == ns.len() + 1 && same(n, ns)) {
        return Some(i);
    }
    let units = wide(ns)?;
    if names.try_reserve(1).is_err() {
        return None;
    }
    names.push(units);
    Some(names.len() - 1)
}

/// Whether a pooled (terminated) string is `s`.
fn same(pooled: &[u16], s: &str) -> bool {
    pooled.iter().copied().take(pooled.len() - 1).eq(s.encode_utf16())
}

/// A string handed to a handler: where it starts, and how many
/// characters it is, which never counts the terminator.
///
/// Every string this reader hands over is terminated, although SAX
/// gives a length with each one and a handler is meant to go by that.
/// It has to be: an empty one -- the local name of a namespace
/// declaration, the namespace of an unqualified name -- would otherwise
/// be a pointer to memory nothing has written, since a length of zero
/// says to read nothing there. Handing out such a pointer is this
/// reader's defect whatever the handler then does with it, and a
/// terminator costs one character and makes a C string and a counted
/// one say the same thing.
fn span(s: &[u16]) -> (*const u16, i32) {
    debug_assert!(matches!(s.last(), Some(0)), "a handler's string is terminated");
    (s.as_ptr(), s.len().saturating_sub(1) as i32)
}

/// Appends to a vector, or says the heap refused.
fn push<T>(v: &mut Vec<T>, x: T) -> bool {
    if v.try_reserve(1).is_err() {
        return false;
    }
    v.push(x);
    true
}

/// A copy of `s` on the heap, or None.
fn owned(s: &str) -> Option<String> {
    let mut out = String::new();
    out.try_reserve(s.len()).ok()?;
    out.push_str(s);
    Some(out)
}

/// The function at slot `n` of `obj`'s vtable.
///
/// # Safety
/// `obj` is a COM interface pointer with at least `n + 1` slots.
unsafe fn slot(obj: Obj, n: usize) -> *const () {
    // SAFETY: as the caller promises.
    unsafe { *(*obj.cast::<*const *const ()>()).add(n) }
}

// The shapes of the handler methods this reader calls.
type Call0 = extern "system" fn(Obj) -> HResult;
type Call1 = extern "system" fn(Obj, Obj) -> HResult;
type CallS = extern "system" fn(Obj, *const u16, i32) -> HResult;
type CallSs = extern "system" fn(Obj, *const u16, i32, *const u16, i32) -> HResult;
type CallSss =
    extern "system" fn(Obj, *const u16, i32, *const u16, i32, *const u16, i32) -> HResult;
type CallElement =
    extern "system" fn(Obj, *const u16, i32, *const u16, i32, *const u16, i32, Obj) -> HResult;
type CallError = extern "system" fn(Obj, Obj, *const u16, HResult) -> HResult;
type CallRead = extern "system" fn(Obj, *mut u8, u32, *mut u32) -> HResult;

/// Calls a no-argument method of a handler, if the handler is there.
fn call0(obj: Obj, n: usize) -> HResult {
    if obj.is_null() {
        return S_OK;
    }
    // SAFETY: a handler a program put in, with ISAXContentHandler's or
    // ISAXLexicalHandler's slots.
    let f: Call0 = unsafe { core::mem::transmute::<*const (), Call0>(slot(obj, n)) };
    f(obj)
}

/// Calls a method taking one object.
fn call1(obj: Obj, n: usize, arg: Obj) -> HResult {
    if obj.is_null() {
        return S_OK;
    }
    // SAFETY: as `call0`.
    let f: Call1 = unsafe { core::mem::transmute::<*const (), Call1>(slot(obj, n)) };
    f(obj, arg)
}

/// Calls a method taking one string.
fn call_s(obj: Obj, n: usize, s: &[u16]) -> HResult {
    if obj.is_null() {
        return S_OK;
    }
    // SAFETY: as `call0`.
    let f: CallS = unsafe { core::mem::transmute::<*const (), CallS>(slot(obj, n)) };
    let (p, n) = span(s);
    f(obj, p, n)
}

/// Calls a method taking two strings.
fn call_ss(obj: Obj, n: usize, a: &[u16], b: &[u16]) -> HResult {
    if obj.is_null() {
        return S_OK;
    }
    // SAFETY: as `call0`.
    let f: CallSs = unsafe { core::mem::transmute::<*const (), CallSs>(slot(obj, n)) };
    let ((pa, na), (pb, nb)) = (span(a), span(b));
    f(obj, pa, na, pb, nb)
}

/// Calls a method taking three strings (endElement).
fn call_sss(obj: Obj, n: usize, a: &[u16], b: &[u16], c: &[u16]) -> HResult {
    if obj.is_null() {
        return S_OK;
    }
    // SAFETY: as `call0`.
    let f: CallSss = unsafe { core::mem::transmute::<*const (), CallSss>(slot(obj, n)) };
    let ((pa, na), (pb, nb), (pc, nc)) = (span(a), span(b), span(c));
    f(obj, pa, na, pb, nb, pc, nc)
}

/// Calls startElement.
fn call_element(obj: Obj, a: &[u16], b: &[u16], c: &[u16], attrs: Obj) -> HResult {
    if obj.is_null() {
        return S_OK;
    }
    // SAFETY: as `call0`.
    let f: CallElement =
        unsafe { core::mem::transmute::<*const (), CallElement>(slot(obj, START_ELEMENT)) };
    let ((pa, na), (pb, nb), (pc, nc)) = (span(a), span(b), span(c));
    f(obj, pa, na, pb, nb, pc, nc, attrs)
}

// ---- IUnknown, shared by the reader and its tear-offs ----

extern "system" fn reader_query(this: Obj, riid: *const Guid, out: *mut Obj) -> HResult {
    if out.is_null() || riid.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    // SAFETY: the caller's IID.
    let iid = unsafe { *riid };
    // SAFETY: an interface pointer of ours.
    let r = unsafe { reader_of(this) };
    // The reader hands out its attribute list but refuses the
    // locator, which is Windows' answer to each (measured): a locator
    // reaches a handler through `putDocumentLocator`, never a QI of
    // the reader, and the tear-off answers for itself.
    let answer: Obj = if iid == IID_IUNKNOWN || iid == IID_ISAXXMLREADER {
        ptr::from_mut(r).cast()
    } else if iid == IID_ISAXATTRIBUTES {
        ptr::from_ref(&r.attributes).cast_mut().cast()
    } else {
        // IVBSAXXMLReader and IDispatch are the Automation face of the
        // same reader, which Windows answers for and this does not: a
        // program asking is told so by name, because the refusal is
        // otherwise indistinguishable from a class missing altogether.
        if iid == IID_IVBSAXXMLREADER || iid == IID_IDISPATCH {
            record(b"QI? SAXXMLReader(IVBSAXXMLReader)", LEDGER_NOT_IMPLEMENTED, 0);
        } else {
            record_iid("QI? SAXXMLReader", &iid);
        }
        return E_NOINTERFACE;
    };
    r.refs.fetch_add(1, Ordering::Relaxed);
    put(out, answer);
    S_OK
}

extern "system" fn reader_add_ref(this: Obj) -> u32 {
    // SAFETY: an interface pointer of ours.
    unsafe { reader_of(this) }.refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn reader_release(this: Obj) -> u32 {
    // SAFETY: an interface pointer of ours.
    let r = unsafe { reader_of(this) };
    let left = r.refs.fetch_sub(1, Ordering::Release) - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        for handler in
            [r.content, r.errors, r.lexical, r.dtd, r.decl, r.resolver, r.schema_handler, r.schemas]
        {
            release(handler);
        }
        // SAFETY: the last reference is gone, and the object came from
        // `try_box`.
        unsafe { crate::free_box(ptr::from_mut(r)) };
    }
    left
}

/// Releases a handler a program put in, if there is one.
fn release(obj: Obj) {
    if obj.is_null() {
        return;
    }
    // SAFETY: an interface pointer a program handed us, whose reference
    // we hold.
    let f: extern "system" fn(Obj) -> u32 =
        unsafe { core::mem::transmute::<*const (), extern "system" fn(Obj) -> u32>(slot(obj, 2)) };
    f(obj);
}

/// Takes a reference on a handler a program is putting in.
fn add_ref(obj: Obj) {
    if obj.is_null() {
        return;
    }
    // SAFETY: an interface pointer a program handed us.
    let f: extern "system" fn(Obj) -> u32 =
        unsafe { core::mem::transmute::<*const (), extern "system" fn(Obj) -> u32>(slot(obj, 1)) };
    f(obj);
}

/// The IUnknown of a tear-off: `this` is the address of one of the
/// reader's vtable fields, so the object is that address minus the
/// field's offset.
macro_rules! tear_off {
    ($field:ident, $owner:ident, $query:ident, $add_ref:ident, $release:ident,
     $own_iid:ident) => {
        fn $owner(this: Obj) -> Obj {
            // SAFETY: `this` is the address of the reader's `$field`,
            // which only this DLL hands out.
            unsafe { this.byte_sub(core::mem::offset_of!(Reader, $field)) }
        }
        extern "system" fn $query(this: Obj, riid: *const Guid, out: *mut Obj) -> HResult {
            // Its own interface it answers itself; the reader refuses
            // the locator's, so asking the reader would refuse here too.
            if !riid.is_null() && !out.is_null() {
                // SAFETY: the caller's IID.
                if unsafe { *riid } == $own_iid {
                    // SAFETY: a tear-off pointer of ours.
                    let r = unsafe { reader_of($owner(this)) };
                    r.refs.fetch_add(1, Ordering::Relaxed);
                    put(out, this);
                    return S_OK;
                }
            }
            reader_query($owner(this), riid, out)
        }
        extern "system" fn $add_ref(this: Obj) -> u32 {
            reader_add_ref($owner(this))
        }
        extern "system" fn $release(this: Obj) -> u32 {
            reader_release($owner(this))
        }
    };
}

tear_off!(locator, locator_owner, locator_query, locator_add_ref, locator_release, IID_ISAXLOCATOR);
tear_off!(attributes, attrs_owner, attrs_query, attrs_add_ref, attrs_release, IID_ISAXATTRIBUTES);

// ---- ISAXLocator ----

extern "system" fn locator_column(this: Obj, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: a tear-off pointer of ours.
    let r = unsafe { reader_of(locator_owner(this)) };
    put(out, r.column as i32);
    S_OK
}

extern "system" fn locator_line(this: Obj, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: a tear-off pointer of ours.
    let r = unsafe { reader_of(locator_owner(this)) };
    put(out, r.line as i32);
    S_OK
}

/// getPublicId and getSystemId: the empty string, as Windows' locator
/// answers for a document that was parsed from text.
extern "system" fn locator_empty_id(_this: Obj, out: *mut *const u16) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, EMPTY.as_ptr());
    S_OK
}

static LOCATOR_VTABLE: VTable<7> = VTable([
    locator_query as *const (),
    locator_add_ref as *const (),
    locator_release as *const (),
    locator_column as *const (),
    locator_line as *const (),
    locator_empty_id as *const (),
    locator_empty_id as *const (),
]);

// ---- ISAXAttributes ----

/// The attribute at `index`, or None when the index is outside the list
/// (which is E_INVALIDARG, with the outputs cleared).
fn attr_at(this: Obj, index: i32) -> Option<&'static Attr> {
    // SAFETY: a tear-off pointer of ours.
    let r = unsafe { reader_of(attrs_owner(this)) };
    if index < 0 {
        return None;
    }
    r.attrs.get(index as usize)
}

extern "system" fn attrs_length(this: Obj, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    record(b"ISAXAttributes::getLength", LEDGER_REACHED, 0);
    // SAFETY: a tear-off pointer of ours.
    let r = unsafe { reader_of(attrs_owner(this)) };
    put(out, r.attrs.len() as i32);
    S_OK
}

/// One of the four runs of an attribute, by index.
fn attr_part(
    this: Obj,
    index: i32,
    out: *mut *const u16,
    len: *mut i32,
    part: fn(&Attr) -> &Vec<u16>,
) -> HResult {
    if out.is_null() || len.is_null() {
        return E_POINTER;
    }
    let Some(a) = attr_at(this, index) else {
        put(out, ptr::null());
        put(len, 0);
        return E_INVALIDARG;
    };
    let (p, n) = span(part(a));
    put(out, p);
    put(len, n);
    S_OK
}

extern "system" fn attrs_uri(this: Obj, i: i32, out: *mut *const u16, len: *mut i32) -> HResult {
    if out.is_null() || len.is_null() {
        return E_POINTER;
    }
    record(b"ISAXAttributes::getURI", LEDGER_REACHED, i as u32 as u64);
    // SAFETY: a tear-off pointer of ours; the reader owns it.
    let r = unsafe { reader_of(attrs_owner(this)) };
    let pooled = attr_at(this, i).and_then(|a| r.names.get(a.uri));
    let Some(pooled) = pooled else {
        put(out, ptr::null());
        put(len, 0);
        return E_INVALIDARG;
    };
    let (p, n) = span(pooled);
    put(out, p);
    put(len, n);
    S_OK
}
extern "system" fn attrs_local(this: Obj, i: i32, out: *mut *const u16, len: *mut i32) -> HResult {
    record(b"ISAXAttributes::getLocalName", LEDGER_REACHED, i as u32 as u64);
    attr_part(this, i, out, len, |a| &a.local)
}
extern "system" fn attrs_qname(this: Obj, i: i32, out: *mut *const u16, len: *mut i32) -> HResult {
    record(b"ISAXAttributes::getQName", LEDGER_REACHED, i as u32 as u64);
    attr_part(this, i, out, len, |a| &a.qname)
}
extern "system" fn attrs_value(this: Obj, i: i32, out: *mut *const u16, len: *mut i32) -> HResult {
    record(b"ISAXAttributes::getValue", LEDGER_REACHED, i as u32 as u64);
    attr_part(this, i, out, len, |a| &a.value)
}

/// getType: every attribute of a document read without a DTD is CDATA.
extern "system" fn attrs_type(this: Obj, i: i32, out: *mut *const u16, len: *mut i32) -> HResult {
    if out.is_null() || len.is_null() {
        return E_POINTER;
    }
    record(b"ISAXAttributes::getType", LEDGER_REACHED, i as u32 as u64);
    if attr_at(this, i).is_none() {
        put(out, ptr::null());
        put(len, 0);
        return E_INVALIDARG;
    }
    let (p, n) = span(&CDATA);
    put(out, p);
    put(len, n);
    S_OK
}

#[allow(clippy::too_many_arguments)]
extern "system" fn attrs_name(
    this: Obj,
    index: i32,
    uri: *mut *const u16,
    uri_len: *mut i32,
    local: *mut *const u16,
    local_len: *mut i32,
    qname: *mut *const u16,
    qname_len: *mut i32,
) -> HResult {
    let hr = attrs_uri(this, index, uri, uri_len);
    if hr != S_OK {
        attrs_local(this, index, local, local_len);
        attrs_qname(this, index, qname, qname_len);
        return hr;
    }
    attrs_local(this, index, local, local_len);
    attrs_qname(this, index, qname, qname_len)
}

/// The caller's (pointer, length) run as text, for a lookup by name.
fn run(s: *const u16, n: i32) -> Option<String> {
    if s.is_null() || n < 0 {
        return None;
    }
    let mut out = String::new();
    out.try_reserve(n as usize).ok()?;
    // SAFETY: the caller's run of `n` units.
    let units = unsafe { core::slice::from_raw_parts(s, n as usize) };
    for c in char::decode_utf16(units.iter().copied()) {
        out.push(c.unwrap_or('\u{fffd}'));
    }
    Some(out)
}

/// The index of the attribute whose qname is `name`.
fn index_of_qname(this: Obj, name: &str) -> Option<usize> {
    // SAFETY: a tear-off pointer of ours.
    let r = unsafe { reader_of(attrs_owner(this)) };
    let want = wide(name)?;
    r.attrs.iter().position(|a| a.qname == want)
}

/// The index of the attribute with this namespace and local name.
fn index_of_name(this: Obj, uri: &str, local: &str) -> Option<usize> {
    // SAFETY: a tear-off pointer of ours.
    let r = unsafe { reader_of(attrs_owner(this)) };
    let wl = wide(local)?;
    let names = &r.names;
    r.attrs.iter().position(|a| names.get(a.uri).is_some_and(|n| same(n, uri)) && a.local == wl)
}

extern "system" fn attrs_index_from_name(
    this: Obj,
    uri: *const u16,
    uri_len: i32,
    local: *const u16,
    local_len: i32,
    out: *mut i32,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    record(b"ISAXAttributes::getIndexFromName", LEDGER_REACHED, 0);
    put(out, 0);
    let (Some(u), Some(l)) = (run(uri, uri_len), run(local, local_len)) else {
        return E_INVALIDARG;
    };
    match index_of_name(this, &u, &l) {
        Some(i) => {
            put(out, i as i32);
            S_OK
        }
        None => E_INVALIDARG,
    }
}

extern "system" fn attrs_index_from_qname(
    this: Obj,
    name: *const u16,
    name_len: i32,
    out: *mut i32,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    record(b"ISAXAttributes::getIndexFromQName", LEDGER_REACHED, 0);
    put(out, 0);
    let Some(q) = run(name, name_len) else {
        return E_INVALIDARG;
    };
    match index_of_qname(this, &q) {
        Some(i) => {
            put(out, i as i32);
            S_OK
        }
        None => E_INVALIDARG,
    }
}

/// getTypeFromName and getValueFromName, which differ only in the run
/// they hand back.
#[allow(clippy::too_many_arguments)]
fn from_name(
    this: Obj,
    uri: *const u16,
    uri_len: i32,
    local: *const u16,
    local_len: i32,
    out: *mut *const u16,
    len: *mut i32,
    part: extern "system" fn(Obj, i32, *mut *const u16, *mut i32) -> HResult,
) -> HResult {
    if out.is_null() || len.is_null() {
        return E_POINTER;
    }
    record(b"ISAXAttributes::<part>FromName", LEDGER_REACHED, 0);
    put(out, ptr::null());
    put(len, 0);
    let (Some(u), Some(l)) = (run(uri, uri_len), run(local, local_len)) else {
        return E_INVALIDARG;
    };
    match index_of_name(this, &u, &l) {
        Some(i) => part(this, i as i32, out, len),
        None => E_INVALIDARG,
    }
}

#[allow(clippy::too_many_arguments)]
extern "system" fn attrs_type_from_name(
    this: Obj,
    uri: *const u16,
    uri_len: i32,
    local: *const u16,
    local_len: i32,
    out: *mut *const u16,
    len: *mut i32,
) -> HResult {
    from_name(this, uri, uri_len, local, local_len, out, len, attrs_type)
}

#[allow(clippy::too_many_arguments)]
extern "system" fn attrs_value_from_name(
    this: Obj,
    uri: *const u16,
    uri_len: i32,
    local: *const u16,
    local_len: i32,
    out: *mut *const u16,
    len: *mut i32,
) -> HResult {
    from_name(this, uri, uri_len, local, local_len, out, len, attrs_value)
}

/// getTypeFromQName and getValueFromQName.
fn from_qname(
    this: Obj,
    name: *const u16,
    name_len: i32,
    out: *mut *const u16,
    len: *mut i32,
    part: extern "system" fn(Obj, i32, *mut *const u16, *mut i32) -> HResult,
) -> HResult {
    if out.is_null() || len.is_null() {
        return E_POINTER;
    }
    record(b"ISAXAttributes::<part>FromQName", LEDGER_REACHED, 0);
    put(out, ptr::null());
    put(len, 0);
    let Some(q) = run(name, name_len) else {
        return E_INVALIDARG;
    };
    match index_of_qname(this, &q) {
        Some(i) => part(this, i as i32, out, len),
        None => E_INVALIDARG,
    }
}

extern "system" fn attrs_type_from_qname(
    this: Obj,
    name: *const u16,
    name_len: i32,
    out: *mut *const u16,
    len: *mut i32,
) -> HResult {
    from_qname(this, name, name_len, out, len, attrs_type)
}

extern "system" fn attrs_value_from_qname(
    this: Obj,
    name: *const u16,
    name_len: i32,
    out: *mut *const u16,
    len: *mut i32,
) -> HResult {
    from_qname(this, name, name_len, out, len, attrs_value)
}

static ATTRS_VTABLE: VTable<16> = VTable([
    attrs_query as *const (),
    attrs_add_ref as *const (),
    attrs_release as *const (),
    attrs_length as *const (),
    attrs_uri as *const (),
    attrs_local as *const (),
    attrs_qname as *const (),
    attrs_name as *const (),
    attrs_index_from_name as *const (),
    attrs_index_from_qname as *const (),
    attrs_type as *const (),
    attrs_type_from_name as *const (),
    attrs_type_from_qname as *const (),
    attrs_value as *const (),
    attrs_value_from_name as *const (),
    attrs_value_from_qname as *const (),
]);

// ---- ISAXXMLReader: features ----

extern "system" fn get_feature(this: Obj, name: *const u16, out: *mut i16) -> HResult {
    // SAFETY: an interface pointer of ours.
    let r = unsafe { reader_of(this) };
    let Some(n) = text(name) else {
        return E_POINTER;
    };
    let Some(i) = FEATURES.iter().position(|(f, _)| *f == n) else {
        record_name(b"ISAXXMLReader::getFeature(unknown)", &n);
        return E_INVALIDARG;
    };
    if out.is_null() {
        return E_POINTER;
    }
    put(out, if r.features[i] { VARIANT_TRUE } else { VARIANT_FALSE });
    S_OK
}

extern "system" fn put_feature(this: Obj, name: *const u16, value: i16) -> HResult {
    // SAFETY: an interface pointer of ours.
    let r = unsafe { reader_of(this) };
    let Some(n) = text(name) else {
        return E_POINTER;
    };
    let Some(i) = FEATURES.iter().position(|(f, _)| *f == n) else {
        record_name(b"ISAXXMLReader::putFeature(unknown)", &n);
        return E_INVALIDARG;
    };
    let on = value != VARIANT_FALSE;
    // Windows answers S_OK to both of these (measured). This reader
    // cannot: its scanner always resolves namespaces and reads no
    // document type declarations, so answering S_OK would be a lie
    // about the parse that follows. Each refusal is a ledger row
    // naming itself, which is what a program sees instead.
    if i == F_NAMESPACES && !on {
        record(b"ISAXXMLReader::putFeature(namespaces off)", LEDGER_UNSUPPORTED, 0);
        return E_FAIL;
    }
    if i == F_PROHIBIT_DTD && !on {
        record(
            b"ISAXXMLReader::putFeature(prohibit-dtd off: no DTD is read)",
            LEDGER_UNSUPPORTED,
            0,
        );
        return E_FAIL;
    }
    // The rest are remembered and answered, and the ledger says when
    // one asks for something this reader does not do.
    if on && !FEATURES[i].1 {
        record(
            b"ISAXXMLReader::putFeature(on, and nothing behind it)",
            LEDGER_UNSUPPORTED,
            i as u64,
        );
    }
    r.features[i] = on;
    S_OK
}

// ---- ISAXXMLReader: properties and handlers ----

/// The properties MSXML 6's reader knows, measured name by name
/// (`saxprobe`): two of them are handlers, one is the schema
/// collection, four are strings, two are numbers, one is always empty,
/// and `dom-node` is known but answers E_FAIL outside a parse. A name
/// that is not here is E_INVALIDARG, as `xml-string` and
/// `normalize-line-breaks` are on Windows.
const P_LEXICAL: &str = "http://xml.org/sax/properties/lexical-handler";
const P_DECL: &str = "http://xml.org/sax/properties/declaration-handler";
const P_DOM_NODE: &str = "http://xml.org/sax/properties/dom-node";
const P_SCHEMA_DECL: &str = "schema-declaration-handler";
const P_SCHEMAS: &str = "schemas";
const P_CHARSET: &str = "charset";
const P_DECL_VERSION: &str = "xmldecl-version";
const P_DECL_ENCODING: &str = "xmldecl-encoding";
const P_DECL_STANDALONE: &str = "xmldecl-standalone";
const P_MAX_DEPTH: &str = "max-element-depth";
const P_MAX_SIZE: &str = "max-xml-size";
const P_INPUT_SOURCE: &str = "input-source";

/// A property's name for the ledger: MSXML's are URIs that differ only
/// in their last segment, and a row cut to 96 bytes would otherwise be
/// the same prefix every time.
fn tail(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

/// Records a property or feature nobody here knows, by name.
fn record_name(what: &[u8], name: &str) {
    let mut row = String::new();
    if row.try_reserve(what.len() + name.len() + 2).is_err() {
        record(what, LEDGER_UNSUPPORTED, 0);
        return;
    }
    for &b in what {
        row.push(char::from(b));
    }
    row.push_str(": ");
    row.push_str(tail(name));
    record(row.as_bytes(), LEDGER_UNSUPPORTED, 0);
}

/// A VARIANT holding nothing.
fn empty_variant() -> Variant {
    Variant { vt: VT_EMPTY, reserved: [0; 3], value: [0; 2] }
}

/// A VARIANT holding an interface pointer, with a reference added for
/// the caller.
fn object_variant(vt: u16, obj: Obj) -> Variant {
    add_ref(obj);
    Variant { vt, reserved: [0; 3], value: [obj as usize, 0] }
}

extern "system" fn get_property(this: Obj, name: *const u16, out: *mut Variant) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: an interface pointer of ours.
    let r = unsafe { reader_of(this) };
    let Some(n) = text(name) else {
        return E_POINTER;
    };
    put(out, empty_variant());
    let value = match n.as_str() {
        P_LEXICAL => object_variant(VT_UNKNOWN, r.lexical),
        P_DECL => object_variant(VT_UNKNOWN, r.decl),
        P_SCHEMA_DECL => object_variant(VT_UNKNOWN, r.schema_handler),
        // The collection is an IDispatch on Windows, which is what a
        // program that put one in gets back.
        P_SCHEMAS => object_variant(VT_DISPATCH, r.schemas),
        P_CHARSET => bstr_variant(&r.charset),
        P_DECL_VERSION => bstr_variant(&r.decl_version),
        P_DECL_ENCODING => bstr_variant(&r.decl_encoding),
        P_DECL_STANDALONE => bstr_variant(&r.decl_standalone),
        P_MAX_DEPTH => i4_variant(r.max_depth),
        P_MAX_SIZE => i4_variant(r.max_size),
        // Always empty, on Windows too.
        P_INPUT_SOURCE => empty_variant(),
        // Known, and E_FAIL outside a parse on Windows; this reader
        // builds no tree, so it is E_FAIL always, and says so.
        P_DOM_NODE => {
            record(
                b"ISAXXMLReader::getProperty(dom-node: no tree is built)",
                LEDGER_UNSUPPORTED,
                0,
            );
            return E_FAIL;
        }
        _ => {
            record_name(b"ISAXXMLReader::getProperty(unknown)", &n);
            return E_INVALIDARG;
        }
    };
    put(out, value);
    S_OK
}

/// A VARIANT holding a copy of `s` as a BSTR. Nothing to say is a NULL
/// BSTR of type VT_BSTR, which is what Windows answers for `charset` on
/// a reader that has parsed nothing (measured).
fn bstr_variant(s: &str) -> Variant {
    let value = if s.is_empty() { ptr::null_mut() } else { crate::bstr(s) };
    Variant { vt: VT_BSTR, reserved: [0; 3], value: [value as usize, 0] }
}

/// A VARIANT holding a number.
fn i4_variant(v: i32) -> Variant {
    Variant { vt: VT_I4, reserved: [0; 3], value: [v as u32 as usize, 0] }
}

/// The text of a VARIANT a program is putting in a property.
fn variant_text(value: &Variant) -> Option<String> {
    match value.vt {
        VT_EMPTY | VT_NULL => Some(String::new()),
        VT_BSTR => text(value.value[0] as *const u16).or_else(|| Some(String::new())),
        _ => None,
    }
}

extern "system" fn put_property(this: Obj, name: *const u16, value: Variant) -> HResult {
    // SAFETY: an interface pointer of ours.
    let r = unsafe { reader_of(this) };
    let Some(n) = text(name) else {
        return E_POINTER;
    };
    // The object properties: each is kept with a reference, and the two
    // this reader never consults say so in the ledger when they are put
    // in -- a program whose schemas go unused learns it from the row
    // and not from a document that validated when it should not have.
    let object_field: Option<&mut Obj> = match n.as_str() {
        P_LEXICAL => Some(&mut r.lexical),
        P_DECL => Some(&mut r.decl),
        P_SCHEMA_DECL => Some(&mut r.schema_handler),
        P_SCHEMAS => Some(&mut r.schemas),
        _ => None,
    };
    if let Some(field) = object_field {
        let handler: Obj = match value.vt {
            VT_EMPTY | VT_NULL => ptr::null_mut(),
            VT_UNKNOWN | VT_DISPATCH => value.value[0] as Obj,
            _ => return E_INVALIDARG,
        };
        if !handler.is_null() && (n == P_SCHEMAS || n == P_SCHEMA_DECL) {
            record(
                b"ISAXXMLReader::putProperty(kept, and nothing validates)",
                LEDGER_UNSUPPORTED,
                0,
            );
        }
        add_ref(handler);
        release(*field);
        *field = handler;
        return S_OK;
    }
    match n.as_str() {
        P_CHARSET | P_DECL_VERSION | P_DECL_ENCODING | P_DECL_STANDALONE => {
            let Some(s) = variant_text(&value) else {
                return E_INVALIDARG;
            };
            if n == P_CHARSET && !s.is_empty() {
                // The bytes say what they are (a byte order mark, the
                // declaration): an encoding put here is not used.
                record(
                    b"ISAXXMLReader::putProperty(charset: the bytes decide)",
                    LEDGER_UNSUPPORTED,
                    0,
                );
            }
            let Some(copy) = owned(&s) else {
                return E_OUTOFMEMORY;
            };
            *match n.as_str() {
                P_CHARSET => &mut r.charset,
                P_DECL_VERSION => &mut r.decl_version,
                P_DECL_ENCODING => &mut r.decl_encoding,
                _ => &mut r.decl_standalone,
            } = copy;
            S_OK
        }
        P_MAX_DEPTH | P_MAX_SIZE => {
            let v: i32 = match value.vt {
                VT_EMPTY | VT_NULL => 0,
                VT_I4 | VT_UI4 | VT_INT | VT_UINT => value.value[0] as u32 as i32,
                VT_I2 => value.value[0] as u16 as i16 as i32,
                _ => return E_INVALIDARG,
            };
            if v != 0 {
                record(
                    b"ISAXXMLReader::putProperty(a limit of its own: the scanner's stands)",
                    LEDGER_UNSUPPORTED,
                    v as u32 as u64,
                );
            }
            if n == P_MAX_DEPTH {
                r.max_depth = v;
            } else {
                r.max_size = v;
            }
            S_OK
        }
        P_INPUT_SOURCE => {
            record(b"ISAXXMLReader::putProperty(input-source)", LEDGER_UNSUPPORTED, 0);
            S_OK
        }
        P_DOM_NODE => {
            record(
                b"ISAXXMLReader::putProperty(dom-node: no tree is built)",
                LEDGER_UNSUPPORTED,
                0,
            );
            E_FAIL
        }
        _ => {
            record_name(b"ISAXXMLReader::putProperty(unknown)", &n);
            E_INVALIDARG
        }
    }
}

/// get_contentHandler and its siblings: the very pointer that was put
/// in, with a reference added.
fn get_handler(handler: Obj, out: *mut Obj) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    add_ref(handler);
    put(out, handler);
    S_OK
}

/// put_contentHandler and its siblings.
fn set_handler(field: &mut Obj, value: Obj) -> HResult {
    add_ref(value);
    release(*field);
    *field = value;
    S_OK
}

extern "system" fn get_entity_resolver(this: Obj, out: *mut Obj) -> HResult {
    // SAFETY: an interface pointer of ours.
    get_handler(unsafe { reader_of(this) }.resolver, out)
}
extern "system" fn put_entity_resolver(this: Obj, value: Obj) -> HResult {
    // SAFETY: an interface pointer of ours.
    let r = unsafe { reader_of(this) };
    if !value.is_null() {
        record(b"ISAXXMLReader::putEntityResolver(nothing is resolved)", LEDGER_UNSUPPORTED, 0);
    }
    set_handler(&mut r.resolver, value)
}
extern "system" fn get_content_handler(this: Obj, out: *mut Obj) -> HResult {
    // SAFETY: an interface pointer of ours.
    get_handler(unsafe { reader_of(this) }.content, out)
}
extern "system" fn put_content_handler(this: Obj, value: Obj) -> HResult {
    // SAFETY: an interface pointer of ours.
    set_handler(&mut unsafe { reader_of(this) }.content, value)
}
extern "system" fn get_dtd_handler(this: Obj, out: *mut Obj) -> HResult {
    // SAFETY: an interface pointer of ours.
    get_handler(unsafe { reader_of(this) }.dtd, out)
}
extern "system" fn put_dtd_handler(this: Obj, value: Obj) -> HResult {
    // SAFETY: an interface pointer of ours.
    set_handler(&mut unsafe { reader_of(this) }.dtd, value)
}
extern "system" fn get_error_handler(this: Obj, out: *mut Obj) -> HResult {
    // SAFETY: an interface pointer of ours.
    get_handler(unsafe { reader_of(this) }.errors, out)
}
extern "system" fn put_error_handler(this: Obj, value: Obj) -> HResult {
    // SAFETY: an interface pointer of ours.
    set_handler(&mut unsafe { reader_of(this) }.errors, value)
}

/// getBaseURL and getSecureBaseURL hand out a NUL-terminated string the
/// reader keeps; a fresh reader's is empty.
fn get_url(url: &str, out: *mut *const u16) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    // The buffer has to outlive the call, and the reader's own copy is
    // UTF-8: an empty URL (which is what a reader that was never given
    // one has) is the static empty string, and any other is recorded.
    if url.is_empty() {
        put(out, EMPTY.as_ptr());
        return S_OK;
    }
    record(b"ISAXXMLReader::getBaseURL(a URL was set)", LEDGER_UNSUPPORTED, 0);
    put(out, EMPTY.as_ptr());
    S_OK
}

extern "system" fn get_base_url(this: Obj, out: *mut *const u16) -> HResult {
    // SAFETY: an interface pointer of ours.
    get_url(&unsafe { reader_of(this) }.base_url, out)
}
extern "system" fn get_secure_base_url(this: Obj, out: *mut *const u16) -> HResult {
    // SAFETY: an interface pointer of ours.
    get_url(&unsafe { reader_of(this) }.secure_base_url, out)
}

/// putBaseURL and putSecureBaseURL: kept, and never used -- this reader
/// resolves nothing against a base, because it loads nothing.
fn set_url(field: &mut String, value: *const u16) -> HResult {
    let Some(s) = text(value) else {
        *field = String::new();
        return S_OK;
    };
    if !s.is_empty() {
        record(b"ISAXXMLReader::putBaseURL(kept, nothing is resolved)", LEDGER_UNSUPPORTED, 0);
    }
    let Some(copy) = owned(&s) else {
        return E_OUTOFMEMORY;
    };
    *field = copy;
    S_OK
}

extern "system" fn put_base_url(this: Obj, value: *const u16) -> HResult {
    // SAFETY: an interface pointer of ours.
    set_url(&mut unsafe { reader_of(this) }.base_url, value)
}
extern "system" fn put_secure_base_url(this: Obj, value: *const u16) -> HResult {
    // SAFETY: an interface pointer of ours.
    set_url(&mut unsafe { reader_of(this) }.secure_base_url, value)
}

// ---- ISAXXMLReader: parse ----

/// Everything an IStream holds, read in chunks.
fn read_stream(stream: Obj) -> Option<Vec<u8>> {
    let mut all: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let mut got: u32 = 0;
        // SAFETY: an IStream a program handed us.
        let f: CallRead =
            unsafe { core::mem::transmute::<*const (), CallRead>(slot(stream, STREAM_READ)) };
        let hr = f(stream, chunk.as_mut_ptr(), chunk.len() as u32, &mut got);
        if hr < 0 {
            record(b"ISAXXMLReader::parse(IStream::Read failed)", LEDGER_OTHER, hr as u32 as u64);
            return None;
        }
        if got == 0 {
            return Some(all);
        }
        if all.try_reserve(got as usize).is_err() {
            return None;
        }
        all.extend_from_slice(&chunk[..got as usize]);
    }
}

extern "system" fn parse(this: Obj, value: Variant) -> HResult {
    // A parse calls out to handlers that can call back into the reader
    // (the attribute list and the locator are the reader), so the
    // reader is reached through a pointer from here on and never
    // through a reference held across one of those calls.
    let r: *mut Reader = this.cast();
    match value.vt {
        VT_BSTR => {
            let Some(doc) = text(value.value[0] as *const u16) else {
                // A null BSTR is the empty document, which is the error
                // of having no root element (measured).
                return drive(r, "");
            };
            drive(r, &doc)
        }
        VT_UNKNOWN | VT_DISPATCH => {
            let punk = value.value[0] as Obj;
            if punk.is_null() {
                return E_INVALIDARG;
            }
            let mut stream: Obj = ptr::null_mut();
            // SAFETY: an interface pointer a program handed us.
            let f: extern "system" fn(Obj, *const Guid, *mut Obj) -> HResult = unsafe {
                core::mem::transmute::<
                    *const (),
                    extern "system" fn(Obj, *const Guid, *mut Obj) -> HResult,
                >(slot(punk, 0))
            };
            let hr = f(punk, &IID_ISTREAM, &mut stream);
            if hr != S_OK || stream.is_null() {
                record(
                    b"ISAXXMLReader::parse(an object that is no IStream)",
                    LEDGER_UNSUPPORTED,
                    0,
                );
                return E_INVALIDARG;
            }
            record(b"ISAXXMLReader::parse(an IStream)", LEDGER_REACHED, 0);
            let bytes = read_stream(stream);
            release(stream);
            let Some(bytes) = bytes else {
                return E_OUTOFMEMORY;
            };
            match gala_xml::decode(&bytes) {
                Ok(doc) => drive(r, &doc),
                Err(e) => fail(r, "", &e),
            }
        }
        _ => {
            record(
                b"ISAXXMLReader::parse(a VARIANT that is no text and no stream)",
                LEDGER_UNSUPPORTED,
                u64::from(value.vt),
            );
            E_INVALIDARG
        }
    }
}

extern "system" fn parse_url(_this: Obj, _url: *const u16) -> HResult {
    record(b"ISAXXMLReader::parseURL", LEDGER_NOT_IMPLEMENTED, 0);
    E_NOTIMPL
}

/// Whether an error stands where the text has run out, which is what
/// tells a missing name from a tag the text ends inside of.
fn at_text_end(doc: &str, e: &gala_xml::Error) -> bool {
    let (mut lines, mut chars) = (1u32, 0u32);
    for c in doc.chars() {
        if c == '\n' {
            lines += 1;
            chars = 0;
        } else {
            chars += 1;
        }
    }
    e.line >= lines && e.column.saturating_sub(1) >= chars
}

/// Tells the error handler about an error the scanner found, and answers
/// `parse` with MSXML's code for it. No `endDocument` follows, which is
/// what Windows' reader does.
fn fail(rp: *mut Reader, doc: &str, e: &gala_xml::Error) -> HResult {
    let hr = code_for(e.reason, at_text_end(doc, e));
    // SAFETY: the reader is alive and no call of ours is in flight.
    let r = unsafe { &mut *rp };
    r.line = e.line;
    r.column = e.column.saturating_sub(1);
    let errors = r.errors;
    record(b"ISAXXMLReader::parse(not well formed)", LEDGER_OTHER, hr as u32 as u64);
    if !errors.is_null() {
        // The message is gala's own wording -- Windows' is Microsoft's
        // text -- and ends in CRLF as Windows' does.
        let mut msg = String::new();
        if msg.try_reserve(e.msg.len() + 2).is_ok() {
            msg.push_str(&e.msg);
            msg.push_str("\r\n");
        }
        if let Some(units) = wide(&msg) {
            // SAFETY: the reader is alive; the locator is a tear-off of
            // it and only this DLL hands the address out.
            let locator: Obj = unsafe { &raw mut (*rp).locator }.cast();
            // SAFETY: an ISAXErrorHandler a program put in.
            let f: CallError =
                unsafe { core::mem::transmute::<*const (), CallError>(slot(errors, FATAL_ERROR)) };
            f(errors, locator, units.as_ptr(), hr);
        }
    }
    hr
}

/// Reads `doc` and calls the handlers. The whole of SAX is this loop:
/// the scanner's events in document order, each turned into the calls
/// Windows' reader makes for it.
fn drive(rp: *mut Reader, doc: &str) -> HResult {
    // The handlers are read once: a program that changes one from
    // inside a callback changes the next parse, not this one, which is
    // also what keeps this loop from holding a reference to the reader
    // across a call into it.
    // SAFETY: the reader is alive and no call of ours is in flight.
    let (content, errors, lexical) = unsafe {
        let r = &mut *rp;
        r.line = 1;
        r.column = 0;
        r.attrs = Vec::new();
        r.names = Vec::new();
        (r.content, r.errors, r.lexical)
    };
    if content.is_null() && errors.is_null() && lexical.is_null() {
        // Nothing to tell: Windows reads the document and answers S_OK
        // without even handing over a locator. It still refuses a
        // document that is not well formed.
        return match gala_xml::parse_document(doc.as_bytes()) {
            Ok(_) => S_OK,
            Err(e) => code_for(e.reason, at_text_end(doc, &e)),
        };
    }
    if doc.contains('&') {
        record(b"ISAXXMLReader::parse(a reference: no entity boundaries)", LEDGER_UNSUPPORTED, 0);
    }
    if doc.contains("\r\n") {
        // Windows ends a run of character data where it turned a
        // two-character line ending into one. The scanner this reader
        // drives has already turned every one of them into a line feed,
        // so a run that spans one comes over whole.
        record(
            b"ISAXXMLReader::parse(a two-character line ending: runs not cut there)",
            LEDGER_UNSUPPORTED,
            0,
        );
    }
    // SAFETY: the reader is alive; both are tear-offs of it, and only
    // this DLL hands their addresses out.
    let locator: Obj = unsafe { &raw mut (*rp).locator }.cast();
    // SAFETY: as above.
    let attrs_obj: Obj = unsafe { &raw mut (*rp).attributes }.cast();
    let hr = call1(content, PUT_DOCUMENT_LOCATOR, locator);
    if hr < 0 {
        return hr;
    }

    let mut scan = Scan::new();
    let mut open: Vec<OpenElement> = Vec::new();
    let mut started = false;

    loop {
        let event = match scan.next_event(doc) {
            Ok(e) => e,
            Err(e) => return fail(rp, doc, &e),
        };
        let (line, pos) = scan.line_position(doc);
        // A run of character data ends where its delimiter begins, and
        // Windows' locator has read that delimiter by the time the
        // handler is called: one character further on than the run's
        // last (measured). A CDATA section is not that case.
        let after_text = matches!(event, Event::Text(_));
        // SAFETY: the reader is alive and no call of ours is in flight.
        unsafe {
            (*rp).line = line;
            (*rp).column = if after_text { pos } else { pos.saturating_sub(1) };
        }

        // The XML declaration is not a node a handler hears about, and
        // startDocument comes after it.
        if !started {
            if let Event::Pi { target, data, .. } = &event
                && target == "xml"
            {
                // A program reads the declaration out of the three
                // `xmldecl-` properties, so they are what this one said
                // (and empty when there was none).
                set_declaration(rp, data);
                started = true;
                let hr = call0(content, START_DOCUMENT);
                if hr < 0 {
                    return hr;
                }
                continue;
            }
            // Nothing precedes this node, so startDocument stands at
            // the start of the document, not where the node ends.
            // SAFETY: the reader is alive and no call of ours is in
            // flight.
            let (end_line, end_pos) = unsafe {
                let r = &mut *rp;
                let was = (r.line, r.column);
                r.line = 1;
                r.column = 0;
                was
            };
            started = true;
            let hr = call0(content, START_DOCUMENT);
            if hr < 0 {
                return hr;
            }
            // SAFETY: as above.
            unsafe {
                (*rp).line = end_line;
                (*rp).column = end_pos;
            }
        }

        match event {
            Event::StartElement { ns, name, qname, attrs, .. } => {
                let hr =
                    start_element(rp, content, &ns, &name, &qname, attrs, attrs_obj, &mut open);
                if hr != S_OK {
                    return hr;
                }
            }
            Event::EndElement => {
                let Some(el) = open.pop() else {
                    // The scanner does not hand out an end without a
                    // start, so this cannot happen; answering rather
                    // than panicking keeps a bug out of the program.
                    record(b"ISAXXMLReader::parse(an end with no start)", LEDGER_OTHER, 0);
                    return E_FAIL;
                };
                let (Some(uri), Some(local), Some(qname)) =
                    (wide(&el.uri), wide(&el.local), wide(&el.qname))
                else {
                    return E_OUTOFMEMORY;
                };
                let hr = call_sss(content, END_ELEMENT, &uri, &local, &qname);
                if hr < 0 {
                    return hr;
                }
                for prefix in &el.prefixes {
                    let Some(p) = wide(prefix) else {
                        return E_OUTOFMEMORY;
                    };
                    let hr = call_s(content, END_PREFIX_MAPPING, &p);
                    if hr < 0 {
                        return hr;
                    }
                }
            }
            Event::Text(s) => {
                // The white space between the nodes of the prolog and
                // after the root element is not character data a
                // handler hears about: Windows' reader reports none
                // outside the root, and the scanner hands it over
                // because a reader of fragments needs it.
                if !open.is_empty() {
                    let hr = characters(content, &s);
                    if hr < 0 {
                        return hr;
                    }
                }
            }
            Event::CData(s) => {
                let hr = call0(lexical, START_CDATA);
                if hr < 0 {
                    return hr;
                }
                let hr = characters(content, &s);
                if hr < 0 {
                    return hr;
                }
                let hr = call0(lexical, END_CDATA);
                if hr < 0 {
                    return hr;
                }
            }
            Event::Comment(s) => {
                let Some(units) = wide(&s) else {
                    return E_OUTOFMEMORY;
                };
                let hr = call_s(lexical, COMMENT, &units);
                if hr < 0 {
                    return hr;
                }
            }
            Event::Pi { target, data, .. } => {
                let (Some(t), Some(d)) = (wide(&target), wide(&data)) else {
                    return E_OUTOFMEMORY;
                };
                let hr = call_ss(content, PROCESSING_INSTRUCTION, &t, &d);
                if hr < 0 {
                    return hr;
                }
            }
            Event::End => break,
        }
    }

    call0(content, END_DOCUMENT)
}

/// The XML declaration's pseudo-attributes (`version`, `encoding`,
/// `standalone`), which are written in its data and are what the three
/// `xmldecl-` properties answer. The scanner hands the data over as it
/// stands, because they are not attributes of a tag.
fn set_declaration(rp: *mut Reader, data: &str) {
    for part in ["version", "encoding", "standalone"] {
        let value = pseudo_attribute(data, part).unwrap_or("");
        let Some(copy) = owned(value) else { return };
        // SAFETY: the reader is alive and no call of ours is in flight.
        let r = unsafe { &mut *rp };
        match part {
            "version" => r.decl_version = copy,
            "encoding" => r.decl_encoding = copy,
            _ => r.decl_standalone = copy,
        }
    }
}

/// `name="value"` in the declaration's data, if it is there.
fn pseudo_attribute<'a>(data: &'a str, name: &str) -> Option<&'a str> {
    let at = data.find(name)?;
    let rest = data.get(at + name.len()..)?.trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let body = rest.get(1..)?;
    let end = body.find(quote)?;
    body.get(..end)
}

/// One run of character data. A run is handed over whole, which is what
/// Windows does too except where it normalized a two-character line
/// ending (see the module's note).
fn characters(content: Obj, s: &str) -> HResult {
    if s.is_empty() {
        return S_OK;
    }
    let Some(units) = wide(s) else {
        return E_OUTOFMEMORY;
    };
    call_s(content, CHARACTERS, &units)
}

/// A start tag: the prefixes it declares, then the element, with the
/// attribute list a handler reads through [`ATTRS_VTABLE`].
#[allow(clippy::too_many_arguments)]
fn start_element(
    rp: *mut Reader,
    content: Obj,
    ns: &str,
    name: &str,
    qname: &str,
    attrs: Vec<gala_xml::Attr>,
    attrs_obj: Obj,
    open: &mut Vec<OpenElement>,
) -> HResult {
    // The declarations first, in the order they are written.
    let mut prefixes: Vec<String> = Vec::new();
    for a in &attrs {
        if a.ns != XMLNS_NS {
            continue;
        }
        let prefix = if a.qname == "xmlns" { "" } else { a.name.as_str() };
        let (Some(p), Some(u)) = (wide(prefix), wide(&a.value)) else {
            return E_OUTOFMEMORY;
        };
        let hr = call_ss(content, START_PREFIX_MAPPING, &p, &u);
        if hr < 0 {
            return hr;
        }
        let Some(owned_prefix) = owned(prefix) else {
            return E_OUTOFMEMORY;
        };
        if !push(&mut prefixes, owned_prefix) {
            return E_OUTOFMEMORY;
        }
    }

    // The attribute list: the ordinary attributes in document order,
    // then the declarations, each with an empty local name. With
    // namespace-prefixes off the declarations are left out.
    // SAFETY: the reader is alive and no call of ours is in flight.
    let keep_declarations = unsafe { (*rp).features[F_NAMESPACE_PREFIXES] };
    let mut list: Vec<Attr> = Vec::new();
    for declarations in [false, true] {
        if declarations && !keep_declarations {
            break;
        }
        for a in &attrs {
            if (a.ns == XMLNS_NS) != declarations {
                continue;
            }
            let local = if declarations { "" } else { a.name.as_str() };
            let (Some(uri), Some(local), Some(q), Some(value)) =
                (intern(rp, &a.ns), wide(local), wide(&a.qname), wide(&a.value))
            else {
                return E_OUTOFMEMORY;
            };
            if !push(&mut list, Attr { uri, local, qname: q, value }) {
                return E_OUTOFMEMORY;
            }
        }
    }
    // SAFETY: as above. The handler reads this list back through the
    // reader's ISAXAttributes while `call_element` runs, which is why
    // nothing here holds a reference to the reader across that call.
    unsafe { (*rp).attrs = list };

    let (Some(uri), Some(local), Some(q)) = (wide(ns), wide(name), wide(qname)) else {
        return E_OUTOFMEMORY;
    };
    let hr = call_element(content, &uri, &local, &q, attrs_obj);
    if hr < 0 {
        return hr;
    }

    let (Some(o_uri), Some(o_local), Some(o_q)) = (owned(ns), owned(name), owned(qname)) else {
        return E_OUTOFMEMORY;
    };
    if !push(open, OpenElement { uri: o_uri, local: o_local, qname: o_q, prefixes }) {
        return E_OUTOFMEMORY;
    }
    S_OK
}

static READER_VTABLE: VTable<21> = VTable([
    reader_query as *const (),
    reader_add_ref as *const (),
    reader_release as *const (),
    get_feature as *const (),
    put_feature as *const (),
    get_property as *const (),
    put_property as *const (),
    get_entity_resolver as *const (),
    put_entity_resolver as *const (),
    get_content_handler as *const (),
    put_content_handler as *const (),
    get_dtd_handler as *const (),
    put_dtd_handler as *const (),
    get_error_handler as *const (),
    put_error_handler as *const (),
    get_base_url as *const (),
    put_base_url as *const (),
    get_secure_base_url as *const (),
    put_secure_base_url as *const (),
    parse as *const (),
    parse_url as *const (),
]);

/// A new reader, asked for the interface the caller wants. Each
/// creation is its own reader, as Windows' class object makes one.
pub fn new_reader(riid: *const Guid, out: *mut Obj) -> HResult {
    if riid.is_null() {
        return E_POINTER;
    }
    let features = {
        let mut f = [false; 10];
        for (i, (_, on)) in FEATURES.iter().enumerate() {
            f[i] = *on;
        }
        f
    };
    let Some(reader) = try_box(Reader {
        vtable: &READER_VTABLE,
        locator: &LOCATOR_VTABLE,
        attributes: &ATTRS_VTABLE,
        refs: AtomicU32::new(1),
        content: ptr::null_mut(),
        errors: ptr::null_mut(),
        lexical: ptr::null_mut(),
        dtd: ptr::null_mut(),
        decl: ptr::null_mut(),
        resolver: ptr::null_mut(),
        schema_handler: ptr::null_mut(),
        schemas: ptr::null_mut(),
        charset: String::new(),
        decl_version: String::new(),
        decl_encoding: String::new(),
        decl_standalone: String::new(),
        // The depth the scanner stops at, which is the number
        // Windows' reader answers here too (measured).
        max_depth: gala_xml::MAX_DEPTH as i32,
        max_size: 0,
        base_url: String::new(),
        secure_base_url: String::new(),
        features,
        line: 1,
        column: 0,
        attrs: Vec::new(),
        names: Vec::new(),
    }) else {
        record(b"SAXXMLReader(out of memory)", LEDGER_OTHER, 0);
        return E_OUTOFMEMORY;
    };
    record(b"SAXXMLReader(created)", LEDGER_REACHED, 0);
    let hr = reader_query(reader.cast(), riid, out);
    reader_release(reader.cast());
    hr
}
