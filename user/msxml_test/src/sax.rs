//! SAXXMLReader 6.0 (`CLSID_SAXXMLReader60`, {88D96A0C-F192-11D4-A65F-...}):
//! MSXML's SAX reader, the class Excel asks ole32 for once it has read
//! the relationships of the workbook it was given, and whose refusal it
//! does not catch (ROADMAP OF).
//!
//! Every expected value here was measured on Windows first, with a
//! recording handler of the same shape as the one below. The
//! measurements the checks are built on:
//!
//! - a fresh reader has no handlers (S_OK and NULL) and an empty base
//!   URL; `putContentHandler(NULL)` is S_OK; `getContentHandler` gives
//!   back the pointer that was put in;
//! - the feature defaults: `namespaces`, `namespace-prefixes`,
//!   `prohibit-dtd` and `lexical-handler/parameter-entities` on, the
//!   rest off; an unknown feature is E_INVALIDARG and leaves the output
//!   alone; turning `namespaces` off is E_FAIL;
//! - `getProperty` of the lexical handler is S_OK and VT_UNKNOWN even
//!   with none set, and of an unknown name E_INVALIDARG with VT_EMPTY;
//! - the callback order: `putDocumentLocator`, `startDocument` after the
//!   XML declaration (which is never a processing instruction), the
//!   content, `endDocument`; `startPrefixMapping` before the
//!   `startElement` that declares the prefix and `endPrefixMapping`
//!   after its `endElement`, both in the order the declarations are
//!   written; an empty element is a start and at once an end; CDATA text
//!   comes through `characters` between `startCDATA` and `endCDATA`; no
//!   character data is reported outside the root element;
//! - the attributes: the ordinary ones in document order and then the
//!   namespace declarations, each of those with the xmlns namespace, an
//!   empty local name and the namespace it binds as its value; every
//!   type is CDATA; an index outside the list and a name that is not
//!   there are E_INVALIDARG with the outputs cleared; with
//!   `namespace-prefixes` off the declarations leave the list;
//! - the code each malformed document ends in (`codes` below, measured
//!   one by one), with `fatalError` carrying it and no `endDocument`
//!   after;
//! - `parse` of a VARIANT that is neither text nor a stream is
//!   E_INVALIDARG, and of a NULL BSTR the empty document's error.
//!
//! Three differences from Windows, measured and written down rather than
//! imitated (ARCHITECTURE "MSXML 6"):
//!
//! - Windows cuts a run of character data after every line break and at
//!   every reference, and brackets a named entity with
//!   `startEntity`/`endEntity`; this reader hands each run over whole.
//!   SAX lets a reader cut a run where it likes.
//! - Because of that, the locator says where the node that was handed
//!   over ends, while Windows', which streams within a node, is one
//!   character further on after character data (it has read the
//!   delimiter) and earlier inside a CDATA section.
//! - `prohibit-dtd` cannot be turned off, because the scanner reads no
//!   document type declarations: E_FAIL, where Windows answers S_OK.

use core::ptr::null_mut;

use super::mutation::info_hr;
use super::*;

const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
const VT_UNKNOWN: u16 = 13;
const VT_DISPATCH: u16 = 9;

const CLSID_SAXXMLREADER60: Guid =
    guid(0x88d9_6a0c, 0xf192, 0x11d4, [0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5]);
const IID_ISAXXMLREADER: Guid =
    guid(0xa4f9_6ed0, 0xf829, 0x476e, [0x81, 0xc0, 0xcd, 0xc7, 0xbd, 0x2a, 0x08, 0x02]);
const IID_ISAXLOCATOR: Guid =
    guid(0x9b7e_472a, 0x0de4, 0x4640, [0xbf, 0xf3, 0x84, 0xd3, 0x8a, 0x05, 0x1b, 0x31]);
const IID_ISAXATTRIBUTES: Guid =
    guid(0xf078_abe1, 0x45d2, 0x4832, [0x91, 0xea, 0x44, 0x66, 0xce, 0x2f, 0x25, 0xc9]);

// ISAXXMLReader's slots (msxml6.h's order).
const GET_FEATURE: usize = 3;
const PUT_FEATURE: usize = 4;
const GET_PROPERTY: usize = 5;
const PUT_PROPERTY: usize = 6;
const GET_CONTENT_HANDLER: usize = 9;
const PUT_CONTENT_HANDLER: usize = 10;
const GET_ERROR_HANDLER: usize = 13;
const PUT_ERROR_HANDLER: usize = 14;
const GET_BASE_URL: usize = 15;
const PARSE: usize = 19;
const PARSE_URL: usize = 20;

// ISAXAttributes' slots, as the recorder reads them.
const ATTRS_LENGTH: usize = 3;
const ATTRS_URI: usize = 4;
const ATTRS_LOCAL: usize = 5;
const ATTRS_QNAME: usize = 6;
const ATTRS_INDEX_FROM_NAME: usize = 8;
const ATTRS_INDEX_FROM_QNAME: usize = 9;
const ATTRS_TYPE: usize = 10;
const ATTRS_VALUE: usize = 13;
const ATTRS_VALUE_FROM_QNAME: usize = 15;

// ISAXLocator's.
const LOCATOR_COLUMN: usize = 3;
const LOCATOR_LINE: usize = 4;

/// A vtable of function pointers, which a static needs a wrapper to be.
#[repr(C)]
struct Vt<const N: usize>([*const (); N]);
// SAFETY: function pointers only.
unsafe impl<const N: usize> Sync for Vt<N> {}

/// The handler the reader calls: one object with three faces (content,
/// errors, lexical), writing every call it gets into `log` as the probe
/// on Windows wrote it to its output.
#[repr(C)]
struct Recorder {
    content: *const Vt<14>,
    errors: *const Vt<6>,
    lexical: *const Vt<10>,
    log: [u8; 4096],
    len: usize,
    /// The locator the reader handed over, read for every record.
    locator: Obj,
    /// Look the attributes up by name as well, for the one document
    /// that measures the lookups.
    probe_lookups: bool,
    /// How many of the strings handed over were not terminated at the
    /// character after their length. A handler is given a length and
    /// should go by it, but an empty string is then a pointer to
    /// nothing in particular, and a reader that hands one out has
    /// written a pointer to memory it never filled; this counts them,
    /// because the transcript cannot show it.
    unterminated: u32,
    /// How many addresses the namespaces of the last start tag were
    /// handed over at. A reader that keeps one string per namespace
    /// gives the same pointer every time, so an element with five
    /// attributes in two namespaces answers 2; Windows' reader answers
    /// 2 for the workbook's root element (measured), with the XML
    /// namespace of its four declarations at one address.
    uri_addresses: u32,
}

impl Recorder {
    fn new() -> Self {
        Recorder {
            content: &CONTENT_VT,
            errors: &ERRORS_VT,
            lexical: &LEXICAL_VT,
            log: [0; 4096],
            len: 0,
            locator: null_mut(),
            probe_lookups: false,
            unterminated: 0,
            uri_addresses: 0,
        }
    }

    fn text(&self) -> &[u8] {
        &self.log[..self.len]
    }
}

/// Empties the transcript before a parse.
fn reset(rec: *mut Recorder) {
    // SAFETY: the recorder is alive and no call is in flight.
    unsafe {
        (*rec).len = 0;
        (*rec).locator = null_mut();
    }
}

/// The recorder `this` belongs to: `this` is the address of one of its
/// vtable fields, so the object is that address minus the offset.
macro_rules! face {
    ($field:ident, $owner:ident, $query:ident) => {
        fn $owner(this: Obj) -> &'static mut Recorder {
            // SAFETY: `this` is the address of the recorder's `$field`,
            // which is the only pointer this program hands the reader.
            unsafe {
                &mut *this.byte_sub(core::mem::offset_of!(Recorder, $field)).cast::<Recorder>()
            }
        }
        extern "system" fn $query(this: Obj, _riid: *const Guid, out: *mut Obj) -> HResult {
            // Every face answers with itself: the reader asks for none.
            // SAFETY: the caller's output.
            unsafe { *out = this };
            S_OK
        }
    };
}

face!(content, content_of, content_query);
face!(errors, errors_of, errors_query);
face!(lexical, lexical_of, lexical_query);

extern "system" fn rec_add_ref(_this: Obj) -> u32 {
    2
}
extern "system" fn rec_release(_this: Obj) -> u32 {
    1
}

fn put_bytes(r: &mut Recorder, s: &[u8]) {
    for &b in s {
        if r.len < r.log.len() {
            r.log[r.len] = b;
            r.len += 1;
        }
    }
}

fn put_dec(r: &mut Recorder, v: u32) {
    let mut d = [0u8; 10];
    let mut n = 0;
    let mut v = v;
    loop {
        d[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        put_bytes(r, &[d[i]]);
    }
}

fn put_hex(r: &mut Recorder, v: u32) {
    let mut d = [0u8; 8];
    for (i, slot) in d.iter_mut().enumerate() {
        *slot = b"0123456789abcdef"[((v >> (28 - 4 * i)) & 0xf) as usize];
    }
    put_bytes(r, &d);
}

/// A (pointer, length) run the reader handed over, with the characters
/// that would break a line escaped.
fn put_run(r: &mut Recorder, s: *const u16, n: i32) {
    if s.is_null() {
        put_bytes(r, b"<null>");
        return;
    }
    // The character after the run. A reader that gives a length is
    // still giving a pointer, and an empty run must point at something
    // readable; reading it here is the check.
    if n >= 0 {
        // SAFETY: the reader says the run is `n` characters, so the
        // character at `n` is the one after it, which every string this
        // reader hands over terminates.
        if unsafe { *s.add(n as usize) } != 0 {
            r.unterminated += 1;
        }
    }
    for i in 0..n.max(0) {
        // SAFETY: the reader's run of `n` units.
        let unit = unsafe { *s.add(i as usize) };
        match unit {
            0x0a => put_bytes(r, b"\\n"),
            0x0d => put_bytes(r, b"\\r"),
            0x09 => put_bytes(r, b"\\t"),
            0x20..=0x7e => put_bytes(r, &[unit as u8]),
            _ => {
                put_bytes(r, b"\\u");
                put_hex(r, u32::from(unit));
            }
        }
    }
}

/// Where the locator says the reader has got to, appended as `@line:col`
/// and ended with a newline.
fn put_where(r: &mut Recorder) {
    put_bytes(r, b"@");
    if r.locator.is_null() {
        put_bytes(r, b"-\n");
        return;
    }
    let (mut line, mut col) = (0i32, 0i32);
    call!(r.locator, LOCATOR_LINE, fn(*mut i32) -> HResult, &mut line);
    call!(r.locator, LOCATOR_COLUMN, fn(*mut i32) -> HResult, &mut col);
    put_dec(r, line as u32);
    put_bytes(r, b":");
    put_dec(r, col as u32);
    put_bytes(r, b"\n");
}

// ---- ISAXContentHandler ----

extern "system" fn c_locator(this: Obj, locator: Obj) -> HResult {
    let r = content_of(this);
    r.locator = locator;
    put_bytes(r, b"locator");
    put_where(r);
    S_OK
}

extern "system" fn c_start_document(this: Obj) -> HResult {
    let r = content_of(this);
    put_bytes(r, b"startDocument");
    put_where(r);
    S_OK
}

extern "system" fn c_end_document(this: Obj) -> HResult {
    let r = content_of(this);
    put_bytes(r, b"endDocument");
    put_where(r);
    S_OK
}

extern "system" fn c_start_prefix(
    this: Obj,
    prefix: *const u16,
    prefix_len: i32,
    uri: *const u16,
    uri_len: i32,
) -> HResult {
    let r = content_of(this);
    put_bytes(r, b"prefix(");
    put_run(r, prefix, prefix_len);
    put_bytes(r, b"|");
    put_run(r, uri, uri_len);
    put_bytes(r, b")");
    put_where(r);
    S_OK
}

extern "system" fn c_end_prefix(this: Obj, prefix: *const u16, prefix_len: i32) -> HResult {
    let r = content_of(this);
    put_bytes(r, b"endPrefix(");
    put_run(r, prefix, prefix_len);
    put_bytes(r, b")");
    put_where(r);
    S_OK
}

/// One run of an attribute, read by index.
fn attr_run(r: &mut Recorder, attrs: Obj, slot: usize, index: i32) {
    let mut s: *const u16 = null_mut();
    let mut n: i32 = 0;
    let hr =
        call!(attrs, slot, fn(i32, *mut *const u16, *mut i32) -> HResult, index, &mut s, &mut n);
    if hr != S_OK {
        put_bytes(r, b"!");
        put_hex(r, hr as u32);
        return;
    }
    put_run(r, s, n);
}

/// The lookups by name and the refusals outside the list, for the one
/// document that measures them.
fn attr_lookups(r: &mut Recorder, attrs: Obj, count: i32) {
    put_bytes(r, b"lookups(");
    let mut index: i32 = -7;
    let x = Wide::new("x");
    let hr = call!(
        attrs,
        ATTRS_INDEX_FROM_QNAME,
        fn(*const u16, i32, *mut i32) -> HResult,
        x.0,
        1,
        &mut index
    );
    put_bytes(r, b"qname:x=");
    put_hex(r, hr as u32);
    put_bytes(r, b"/");
    put_dec(r, index as u32);
    index = -7;
    let zz = Wide::new("zz");
    let hr = call!(
        attrs,
        ATTRS_INDEX_FROM_QNAME,
        fn(*const u16, i32, *mut i32) -> HResult,
        zz.0,
        2,
        &mut index
    );
    put_bytes(r, b" qname:zz=");
    put_hex(r, hr as u32);
    put_bytes(r, b"/");
    put_dec(r, index as u32);
    // By namespace and local name.
    index = -7;
    let ns = Wide::new("urn:A");
    let y = Wide::new("y");
    let hr = call!(
        attrs,
        ATTRS_INDEX_FROM_NAME,
        fn(*const u16, i32, *const u16, i32, *mut i32) -> HResult,
        ns.0,
        5,
        y.0,
        1,
        &mut index
    );
    put_bytes(r, b" name:A,y=");
    put_hex(r, hr as u32);
    put_bytes(r, b"/");
    put_dec(r, index as u32);
    // The value by qname.
    let mut s: *const u16 = null_mut();
    let mut n: i32 = 0;
    let hr = call!(
        attrs,
        ATTRS_VALUE_FROM_QNAME,
        fn(*const u16, i32, *mut *const u16, *mut i32) -> HResult,
        x.0,
        1,
        &mut s,
        &mut n
    );
    put_bytes(r, b" value:x=");
    put_hex(r, hr as u32);
    put_bytes(r, b"/");
    put_run(r, s, n);
    // Past the end and below zero: the outputs are cleared.
    s = core::ptr::dangling();
    n = -7;
    let hr = call!(
        attrs,
        ATTRS_QNAME,
        fn(i32, *mut *const u16, *mut i32) -> HResult,
        count,
        &mut s,
        &mut n
    );
    put_bytes(r, b" past=");
    put_hex(r, hr as u32);
    put_bytes(r, if s.is_null() { &b"/null/"[..] } else { &b"/set/"[..] });
    put_dec(r, n as u32);
    n = -7;
    let hr = call!(
        attrs,
        ATTRS_QNAME,
        fn(i32, *mut *const u16, *mut i32) -> HResult,
        -1,
        &mut s,
        &mut n
    );
    put_bytes(r, b" below=");
    put_hex(r, hr as u32);
    put_bytes(r, b")");
}

#[allow(clippy::too_many_arguments)]
extern "system" fn c_start_element(
    this: Obj,
    uri: *const u16,
    uri_len: i32,
    local: *const u16,
    local_len: i32,
    qname: *const u16,
    qname_len: i32,
    attrs: Obj,
) -> HResult {
    let r = content_of(this);
    put_bytes(r, b"start(");
    put_run(r, uri, uri_len);
    put_bytes(r, b"|");
    put_run(r, local, local_len);
    put_bytes(r, b"|");
    put_run(r, qname, qname_len);
    put_bytes(r, b")");
    let mut count: i32 = -1;
    call!(attrs, ATTRS_LENGTH, fn(*mut i32) -> HResult, &mut count);
    // How many addresses the namespaces came at, before anything is
    // written down about them.
    let mut seen: [*const u16; 16] = [core::ptr::null(); 16];
    let mut addresses: u32 = 0;
    for i in 0..count.min(16) {
        let mut u: *const u16 = core::ptr::null();
        let mut n: i32 = 0;
        if call!(attrs, ATTRS_URI, fn(i32, *mut *const u16, *mut i32) -> HResult, i, &mut u, &mut n)
            == S_OK
            && !seen[..addresses as usize].contains(&u)
        {
            seen[addresses as usize] = u;
            addresses += 1;
        }
    }
    r.uri_addresses = addresses;
    for i in 0..count {
        put_bytes(r, b"[");
        attr_run(r, attrs, ATTRS_QNAME, i);
        put_bytes(r, b"|");
        attr_run(r, attrs, ATTRS_URI, i);
        put_bytes(r, b"|");
        attr_run(r, attrs, ATTRS_LOCAL, i);
        put_bytes(r, b"|");
        attr_run(r, attrs, ATTRS_VALUE, i);
        put_bytes(r, b"|");
        attr_run(r, attrs, ATTRS_TYPE, i);
        put_bytes(r, b"]");
    }
    if r.probe_lookups {
        attr_lookups(r, attrs, count);
    }
    put_where(r);
    S_OK
}

extern "system" fn c_end_element(
    this: Obj,
    uri: *const u16,
    uri_len: i32,
    local: *const u16,
    local_len: i32,
    qname: *const u16,
    qname_len: i32,
) -> HResult {
    let r = content_of(this);
    put_bytes(r, b"end(");
    put_run(r, uri, uri_len);
    put_bytes(r, b"|");
    put_run(r, local, local_len);
    put_bytes(r, b"|");
    put_run(r, qname, qname_len);
    put_bytes(r, b")");
    put_where(r);
    S_OK
}

extern "system" fn c_characters(this: Obj, s: *const u16, n: i32) -> HResult {
    let r = content_of(this);
    put_bytes(r, b"chars(");
    put_run(r, s, n);
    put_bytes(r, b")");
    put_where(r);
    S_OK
}

extern "system" fn c_ignorable(this: Obj, s: *const u16, n: i32) -> HResult {
    let r = content_of(this);
    put_bytes(r, b"ignorable(");
    put_run(r, s, n);
    put_bytes(r, b")");
    put_where(r);
    S_OK
}

extern "system" fn c_pi(
    this: Obj,
    target: *const u16,
    target_len: i32,
    data: *const u16,
    data_len: i32,
) -> HResult {
    let r = content_of(this);
    put_bytes(r, b"pi(");
    put_run(r, target, target_len);
    put_bytes(r, b"|");
    put_run(r, data, data_len);
    put_bytes(r, b")");
    put_where(r);
    S_OK
}

extern "system" fn c_skipped(this: Obj, s: *const u16, n: i32) -> HResult {
    let r = content_of(this);
    put_bytes(r, b"skipped(");
    put_run(r, s, n);
    put_bytes(r, b")");
    put_where(r);
    S_OK
}

static CONTENT_VT: Vt<14> = Vt([
    content_query as *const (),
    rec_add_ref as *const (),
    rec_release as *const (),
    c_locator as *const (),
    c_start_document as *const (),
    c_end_document as *const (),
    c_start_prefix as *const (),
    c_end_prefix as *const (),
    c_start_element as *const (),
    c_end_element as *const (),
    c_characters as *const (),
    c_ignorable as *const (),
    c_pi as *const (),
    c_skipped as *const (),
]);

// ---- ISAXErrorHandler ----

/// error, fatalError and ignorableWarning all record the code; only
/// fatalError is ever called for a document that is not well formed.
extern "system" fn e_error(this: Obj, _locator: Obj, msg: *const u16, hr: HResult) -> HResult {
    let r = errors_of(this);
    put_bytes(r, b"error(");
    put_hex(r, hr as u32);
    put_bytes(r, b"|");
    let mut n = 0;
    while !msg.is_null() {
        // SAFETY: a NUL-terminated message from the reader.
        if unsafe { *msg.add(n) } == 0 {
            break;
        }
        n += 1;
    }
    put_run(r, msg, n as i32);
    put_bytes(r, b")\n");
    S_OK
}

extern "system" fn e_fatal(this: Obj, locator: Obj, msg: *const u16, hr: HResult) -> HResult {
    let r = errors_of(this);
    put_bytes(r, b"fatal(");
    put_hex(r, hr as u32);
    put_bytes(r, b"|");
    let mut n = 0;
    while !msg.is_null() {
        // SAFETY: a NUL-terminated message from the reader.
        if unsafe { *msg.add(n) } == 0 {
            break;
        }
        n += 1;
    }
    // The wording is gala's own, so only its presence is checked; the
    // code is the contract.
    put_bytes(r, if n > 0 { &b"a message"[..] } else { &b"no message"[..] });
    put_bytes(r, b")");
    r.locator = locator;
    put_where(r);
    S_OK
}

static ERRORS_VT: Vt<6> = Vt([
    errors_query as *const (),
    rec_add_ref as *const (),
    rec_release as *const (),
    e_error as *const (),
    e_fatal as *const (),
    e_error as *const (),
]);

// ---- ISAXLexicalHandler ----

extern "system" fn x_start_cdata(this: Obj) -> HResult {
    let r = lexical_of(this);
    put_bytes(r, b"cdata-start");
    put_where(r);
    S_OK
}
extern "system" fn x_end_cdata(this: Obj) -> HResult {
    let r = lexical_of(this);
    put_bytes(r, b"cdata-end");
    put_where(r);
    S_OK
}
extern "system" fn x_comment(this: Obj, s: *const u16, n: i32) -> HResult {
    let r = lexical_of(this);
    put_bytes(r, b"comment(");
    put_run(r, s, n);
    put_bytes(r, b")");
    put_where(r);
    S_OK
}
extern "system" fn x_nothing(_this: Obj) -> HResult {
    S_OK
}
extern "system" fn x_nothing_s(_this: Obj, _s: *const u16, _n: i32) -> HResult {
    S_OK
}
#[allow(clippy::too_many_arguments)]
extern "system" fn x_nothing_dtd(
    _this: Obj,
    _a: *const u16,
    _an: i32,
    _b: *const u16,
    _bn: i32,
    _c: *const u16,
    _cn: i32,
) -> HResult {
    S_OK
}

static LEXICAL_VT: Vt<10> = Vt([
    lexical_query as *const (),
    rec_add_ref as *const (),
    rec_release as *const (),
    x_nothing_dtd as *const (),
    x_nothing as *const (),
    x_nothing_s as *const (),
    x_nothing_s as *const (),
    x_start_cdata as *const (),
    x_end_cdata as *const (),
    x_comment as *const (),
]);

// ---- the checks ----

/// Compares the transcript with what Windows' reader produced, and on a
/// mismatch prints a window around the first byte that differs (the
/// output line holds 200 bytes, and a transcript is longer).
///
/// The recorder is reached through a raw pointer, here and everywhere
/// below: the reader writes into it through the interface pointers it
/// was given, so a reference held across a `parse` would promise the
/// compiler an exclusivity that does not hold -- and a release build
/// did read the length from before the parse.
fn recording(rec: *const Recorder, what: &str) {
    // SAFETY: the recorder is alive and no call is in flight.
    let got = unsafe { &*rec }.text();
    let mut i = 0;
    while i < got.len() {
        let e = (i + 150).min(got.len());
        Line::new()
            .s(NAME.as_bytes())
            .s(b": info ")
            .s(what.as_bytes())
            .s(b" ")
            .dec(i as u64)
            .s(b" ")
            .s(&got[i..e])
            .s(b"\r\n")
            .print();
        i = e;
    }
}

fn transcript(c: &mut Checks, rec: *const Recorder, want: &str) -> Result<(), u32> {
    // SAFETY: the recorder is alive and no call is in flight.
    let r = unsafe { &*rec };
    let got = r.text();
    let w = want.as_bytes();
    if got == w {
        return c.ok(true, 0);
    }
    let mut at = 0;
    while at < got.len() && at < w.len() && got[at] == w[at] {
        at += 1;
    }
    let from = at.saturating_sub(20);
    let to_got = (at + 60).min(got.len());
    let to_want = (at + 60).min(w.len());
    Line::new().s(b"  sax: transcripts differ at ").dec(at as u64).s(b"\r\n").print();
    Line::new().s(b"   got: ").s(&got[from..to_got]).s(b"\r\n").print();
    Line::new().s(b"  want: ").s(&w[from..to_want]).s(b"\r\n").print();
    c.ok(false, at as u64)
}

/// Parses `doc` from a BSTR and answers what `parse` did. The BSTR
/// belongs to the `Wide`, so the VARIANT is passed by value and never
/// cleared.
fn parse_text(reader: Obj, doc: &str) -> HResult {
    let text = Wide::new(doc);
    call!(reader, PARSE, fn(Variant) -> HResult, Variant::bstr(&text))
}

fn feature(c: &mut Checks, reader: Obj, name: &str, want: i16) -> Result<(), u32> {
    let n = Wide::new(name);
    let mut got: i16 = 123;
    c.hr(call!(reader, GET_FEATURE, fn(*const u16, *mut i16) -> HResult, n.0, &mut got), S_OK)?;
    c.eq(got as u16 as u64, want as u16 as u64)
}

/// The document every rule of the reader is read off, the one the probe
/// on Windows parsed. Line endings are single newlines so that the
/// columns below are the characters of each line.
/// Excel's own workbook part, cut down to its root element: a default
/// namespace, two more prefixes, and `mc:Ignorable` standing between
/// the declarations (the shape MSO walks the attribute list of).
const WORKBOOK_ROOT: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n<workbook xmlns=\"urn:main\" xmlns:r=\"urn:rel\" xmlns:mc=\"urn:mc\" mc:Ignorable=\"x15\" xmlns:x15=\"urn:x15\"/>";

const WORKBOOK_ROOT_TRANSCRIPT: &str = "locator@1:0\nstartDocument@1:55\nprefix(|urn:main)@2:103\nprefix(r|urn:rel)@2:103\nprefix(mc|urn:mc)@2:103\nprefix(x15|urn:x15)@2:103\nstart(urn:main|workbook|workbook)[mc:Ignorable|urn:mc|Ignorable|x15|CDATA][xmlns|http://www.w3.org/2000/xmlns/||urn:main|CDATA][xmlns:r|http://www.w3.org/2000/xmlns/||urn:rel|CDATA][xmlns:mc|http://www.w3.org/2000/xmlns/||urn:mc|CDATA][xmlns:x15|http://www.w3.org/2000/xmlns/||urn:x15|CDATA]@2:103\nend(urn:main|workbook|workbook)@2:103\nendPrefix()@2:103\nendPrefix(r)@2:103\nendPrefix(mc)@2:103\nendPrefix(x15)@2:103\nendDocument@2:103\n";

/// The same, with the nested element that declares `x15` a second time
/// while its parent's declaration is still open.
const WORKBOOK_NESTED: &str = "<workbook xmlns=\"urn:main\" xmlns:mc=\"urn:mc\" mc:Ignorable=\"x15\" xmlns:x15=\"urn:x15\"><ext uri=\"{140A7094}\" xmlns:x15=\"urn:x15\"><x15:workbookPr chartTrackingRefBase=\"1\"/></ext></workbook>";

const WORKBOOK_NESTED_TRANSCRIPT: &str = "locator@1:0\nstartDocument@1:0\nprefix(|urn:main)@1:84\nprefix(mc|urn:mc)@1:84\nprefix(x15|urn:x15)@1:84\nstart(urn:main|workbook|workbook)[mc:Ignorable|urn:mc|Ignorable|x15|CDATA][xmlns|http://www.w3.org/2000/xmlns/||urn:main|CDATA][xmlns:mc|http://www.w3.org/2000/xmlns/||urn:mc|CDATA][xmlns:x15|http://www.w3.org/2000/xmlns/||urn:x15|CDATA]@1:84\nprefix(x15|urn:x15)@1:126\nstart(urn:main|ext|ext)[uri||uri|{140A7094}|CDATA][xmlns:x15|http://www.w3.org/2000/xmlns/||urn:x15|CDATA]@1:126\nstart(urn:x15|workbookPr|x15:workbookPr)[chartTrackingRefBase||chartTrackingRefBase|1|CDATA]@1:168\nend(urn:x15|workbookPr|x15:workbookPr)@1:168\nend(urn:main|ext|ext)@1:174\nendPrefix(x15)@1:174\nend(urn:main|workbook|workbook)@1:185\nendPrefix()@1:185\nendPrefix(mc)@1:185\nendPrefix(x15)@1:185\nendDocument@1:185\n";

const SAX_DOC: &str = "<?xml version=\"1.0\"?>\n\
<!-- a comment -->\n\
<?pi some data?>\n\
<r xmlns:a=\"urn:A\" x=\"1\" a:y=\"2\">\n\
\x20 <a:c>text</a:c>\n\
\x20 <e/>\n\
\x20 <![CDATA[raw <> &]]>\n\
\x20 mixed &amp; text\n\
</r>\n";

/// What Windows' reader called the handler with for [`SAX_DOC`], with
/// the two differences this reader's module documents folded in: the
/// character runs are whole, and the locator is where a node ends.
const SAX_TRANSCRIPT: &str = "locator@1:0\n\
startDocument@1:21\n\
comment( a comment )@2:18\n\
pi(pi|some data)@3:16\n\
prefix(a|urn:A)@4:33\n\
start(|r|r)[x||x|1|CDATA][a:y|urn:A|y|2|CDATA][xmlns:a|http://www.w3.org/2000/xmlns/||urn:A|CDATA]@4:33\n\
chars(\\n  )@5:2\n\
start(urn:A|c|a:c)@5:7\n\
chars(text)@5:11\n\
end(urn:A|c|a:c)@5:17\n\
chars(\\n  )@6:2\n\
start(|e|e)@6:6\n\
end(|e|e)@6:6\n\
chars(\\n  )@7:2\n\
cdata-start@7:22\n\
chars(raw <> &)@7:22\n\
cdata-end@7:22\n\
chars(\\n  mixed & text\\n)@9:0\n\
end(|r|r)@9:4\n\
endPrefix(a)@9:4\n\
endDocument@10:0\n";

pub fn sax(c: &mut Checks) -> Result<(), u32> {
    let mut reader: Obj = null_mut();
    // SAFETY: valid GUIDs and output.
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_SAXXMLREADER60,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ISAXXMLREADER,
            &mut reader,
        )
    };
    c.hr(hr, S_OK)?;
    c.ok(!reader.is_null(), reader as u64)?;

    // The interfaces a reader answers for, and the one it does not.
    // Measured on Windows: it hands out its attribute list, and
    // refuses its locator -- a locator reaches a handler through
    // `putDocumentLocator`, never a QI of the reader.
    let (hr, unk) = query(reader, &IID_IUNKNOWN);
    c.hr(hr, S_OK)?;
    release(unk);
    let (hr, attrs) = query(reader, &IID_ISAXATTRIBUTES);
    c.hr(hr, S_OK)?;
    release(attrs);
    let (hr, _) = query(reader, &IID_ISAXLOCATOR);
    c.hr(hr, E_NOINTERFACE)?;
    // IVBSAXXMLReader and IDispatch, the Automation face, Windows
    // answers for and gala does not (ROADMAP OF): not asserted here,
    // because the two would differ and a test that says so of Windows
    // would be saying something untrue.

    // A fresh reader.
    let mut handler: Obj = reader;
    c.hr(call!(reader, GET_CONTENT_HANDLER, fn(*mut Obj) -> HResult, &mut handler), S_OK)?;
    c.ok(handler.is_null(), handler as u64)?;
    handler = reader;
    c.hr(call!(reader, GET_ERROR_HANDLER, fn(*mut Obj) -> HResult, &mut handler), S_OK)?;
    c.ok(handler.is_null(), handler as u64)?;
    let mut url: *const u16 = null_mut();
    c.hr(call!(reader, GET_BASE_URL, fn(*mut *const u16) -> HResult, &mut url), S_OK)?;
    c.ok(!url.is_null(), url as u64)?;
    // SAFETY: a NUL-terminated string from the reader.
    c.ok(unsafe { *url } == 0, 0)?;
    c.hr(call!(reader, PUT_CONTENT_HANDLER, fn(Obj) -> HResult, null_mut()), S_OK)?;

    // The features a reader starts with.
    feature(c, reader, "http://xml.org/sax/features/namespaces", VARIANT_TRUE)?;
    feature(c, reader, "http://xml.org/sax/features/namespace-prefixes", VARIANT_TRUE)?;
    feature(c, reader, "http://xml.org/sax/features/external-general-entities", VARIANT_FALSE)?;
    feature(c, reader, "http://xml.org/sax/features/external-parameter-entities", VARIANT_FALSE)?;
    feature(
        c,
        reader,
        "http://xml.org/sax/features/lexical-handler/parameter-entities",
        VARIANT_TRUE,
    )?;
    feature(c, reader, "exhaustive-errors", VARIANT_FALSE)?;
    feature(c, reader, "schema-validation", VARIANT_FALSE)?;
    feature(c, reader, "prohibit-dtd", VARIANT_TRUE)?;
    feature(c, reader, "use-schema-location", VARIANT_FALSE)?;
    feature(c, reader, "server-http-request", VARIANT_FALSE)?;
    // A feature nobody knows: E_INVALIDARG, and the output is left as
    // it was (measured).
    let unknown = Wide::new("nonsense-feature");
    let mut got: i16 = 123;
    c.hr(
        call!(reader, GET_FEATURE, fn(*const u16, *mut i16) -> HResult, unknown.0, &mut got),
        E_INVALIDARG,
    )?;
    c.eq(got as u64, 123)?;
    // Turning namespaces off, and prohibit-dtd off, Windows answers
    // S_OK; this reader answers E_FAIL, because its scanner always
    // resolves namespaces and reads no document type declarations
    // (ARCHITECTURE "The SAX reader"). Reported and not asserted:
    // the two differ, so either answer written here would be untrue
    // of one of them. Each is put back the way it was, so what comes
    // after reads the same document on both.
    let ns = Wide::new("http://xml.org/sax/features/namespaces");
    info_hr(
        "putFeature(namespaces off)",
        call!(reader, PUT_FEATURE, fn(*const u16, i16) -> HResult, ns.0, VARIANT_FALSE),
    );
    c.hr(call!(reader, PUT_FEATURE, fn(*const u16, i16) -> HResult, ns.0, VARIANT_TRUE), S_OK)?;
    let dtd = Wide::new("prohibit-dtd");
    info_hr(
        "putFeature(prohibit-dtd off)",
        call!(reader, PUT_FEATURE, fn(*const u16, i16) -> HResult, dtd.0, VARIANT_FALSE),
    );
    c.hr(call!(reader, PUT_FEATURE, fn(*const u16, i16) -> HResult, dtd.0, VARIANT_TRUE), S_OK)?;

    // The properties: the twelve names MSXML 6 knows, with the type of
    // value each answers with (measured name by name), and the ones it
    // does not know.
    let lexical_name = Wide::new("http://xml.org/sax/properties/lexical-handler");
    for (name, want_hr, want_vt, want_value) in [
        ("http://xml.org/sax/properties/lexical-handler", S_OK, VT_UNKNOWN, 0),
        ("http://xml.org/sax/properties/declaration-handler", S_OK, VT_UNKNOWN, 0),
        ("schema-declaration-handler", S_OK, VT_UNKNOWN, 0),
        ("schemas", S_OK, VT_DISPATCH, 0),
        ("charset", S_OK, VT_BSTR, 0),
        ("xmldecl-version", S_OK, VT_BSTR, 0),
        ("xmldecl-encoding", S_OK, VT_BSTR, 0),
        ("xmldecl-standalone", S_OK, VT_BSTR, 0),
        // The only one a fresh reader has a value in: the depth it
        // stops at, 256 (measured).
        ("max-element-depth", S_OK, VT_I4, 256),
        ("max-xml-size", S_OK, VT_I4, 0),
        ("input-source", S_OK, VT_EMPTY, 0),
        // Known, and E_FAIL on Windows for a reader with no parse in
        // flight; this reader builds no tree, so it is always E_FAIL.
        ("http://xml.org/sax/properties/dom-node", E_FAIL, VT_EMPTY, 0),
        // Not properties of this reader at all.
        ("http://xml.org/sax/properties/xml-string", E_INVALIDARG, VT_EMPTY, 0),
        ("normalize-line-breaks", E_INVALIDARG, VT_EMPTY, 0),
        ("nonsense-property", E_INVALIDARG, VT_EMPTY, 0),
    ] {
        let n = Wide::new(name);
        let mut v = Variant::i4(7);
        c.hr(
            call!(reader, GET_PROPERTY, fn(*const u16, *mut Variant) -> HResult, n.0, &mut v),
            want_hr,
        )?;
        c.eq(u64::from(v.vt), u64::from(want_vt))?;
        // The object ones are NULL and the strings a NULL BSTR (vt
        // VT_BSTR all the same, measured); only the depth has a value.
        c.eq(v.value[0] as u64, want_value)?;
        v.clear();
    }

    // With no handler at all a well-formed document is S_OK in silence,
    // and a malformed one still answers its code.
    c.hr(parse_text(reader, "<a>t</a>"), S_OK)?;
    c.code(parse_text(reader, "<a><b></a>"), 0xc00c_ee3bu32 as i32)?;

    // Now the handlers, and the document every rule is read off.
    let mut recorder = Recorder::new();
    let rec: *mut Recorder = &raw mut recorder;
    // SAFETY: the recorder is alive for the rest of this function.
    let content: Obj = unsafe { &raw mut (*rec).content }.cast();
    // SAFETY: as above.
    let errors: Obj = unsafe { &raw mut (*rec).errors }.cast();
    // SAFETY: as above.
    let lexical: Obj = unsafe { &raw mut (*rec).lexical }.cast();
    c.hr(call!(reader, PUT_CONTENT_HANDLER, fn(Obj) -> HResult, content), S_OK)?;
    c.hr(call!(reader, PUT_ERROR_HANDLER, fn(Obj) -> HResult, errors), S_OK)?;
    let mut lex = Variant::empty();
    lex.vt = VT_UNKNOWN;
    lex.value = [lexical as usize, 0];
    c.hr(
        call!(
            reader,
            PUT_PROPERTY,
            fn(*const u16, Variant) -> HResult,
            lexical_name.0,
            Variant { vt: lex.vt, reserved: lex.reserved, value: lex.value }
        ),
        S_OK,
    )?;
    // getContentHandler gives back the very pointer that was put in.
    handler = null_mut();
    c.hr(call!(reader, GET_CONTENT_HANDLER, fn(*mut Obj) -> HResult, &mut handler), S_OK)?;
    c.ok(handler == content, handler as u64)?;

    reset(rec);
    c.hr(parse_text(reader, SAX_DOC), S_OK)?;
    // This document holds an entity reference and a CDATA section,
    // which Windows cuts character data at and this reader does not
    // (ARCHITECTURE "The SAX reader"), so the two recordings differ
    // by design. Recorded rather than asserted: the log of each
    // reader says what that reader did, and a transcript asserted
    // here would be untrue of one of them. The documents below, which
    // are the shapes a spreadsheet's parts are built of, hold neither
    // and are asserted.
    recording(rec, "sax transcript(entities and CDATA)");
    let _ = SAX_TRANSCRIPT;

    // The attribute lookups, and what the list answers outside itself.
    reset(rec);
    // SAFETY: the recorder is alive and no call is in flight.
    unsafe { (*rec).probe_lookups = true };
    c.hr(parse_text(reader, "<r xmlns:a=\"urn:A\" x=\"1\" a:y=\"2\"/>"), S_OK)?;
    // SAFETY: the recorder is alive and no call is in flight.
    unsafe { (*rec).probe_lookups = false };
    transcript(
        c,
        rec,
        "locator@1:0\n\
         startDocument@1:0\n\
         prefix(a|urn:A)@1:34\n\
         start(|r|r)[x||x|1|CDATA][a:y|urn:A|y|2|CDATA][xmlns:a|http://www.w3.org/2000/xmlns/||urn:A|CDATA]\
         lookups(qname:x=00000000/0 qname:zz=80070057/0 name:A,y=00000000/1 \
         value:x=00000000/1 past=80070057/null/0 below=80070057)@1:34\n\
         end(|r|r)@1:34\n\
         endPrefix(a)@1:34\n\
         endDocument@1:34\n",
    )?;

    // How many strings the handler was given that were not
    // terminated. This reader terminates every one, an empty local
    // name and an empty namespace included, because a zero-length
    // string is otherwise a pointer to memory nothing wrote; MSXML
    // does not, and SAX does not require it (a length comes with each
    // string). Recorded, so each reader's log says what it did.
    // SAFETY: the recorder is alive and no parse is in flight.
    info_hr("strings handed over unterminated", unsafe { (*rec).unterminated } as HResult);

    // The declaration's three pseudo-attributes are what the
    // `xmldecl-` properties answer afterwards (measured).
    c.hr(
        parse_text(reader, "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><a/>"),
        S_OK,
    )?;
    for (name, want) in
        [("xmldecl-version", "1.0"), ("xmldecl-encoding", "UTF-8"), ("xmldecl-standalone", "yes")]
    {
        let n = Wide::new(name);
        let mut v = Variant::empty();
        c.hr(
            call!(reader, GET_PROPERTY, fn(*const u16, *mut Variant) -> HResult, n.0, &mut v),
            S_OK,
        )?;
        c.eq(u64::from(v.vt), u64::from(VT_BSTR))?;
        c.var_text(&mut v, want)?;
    }

    // The two shapes a spreadsheet's own parts are built of, which is
    // what Excel hands this reader: the workbook's root element, with a
    // default namespace, three prefixes and an ordinary attribute
    // standing between the declarations; and a nested element that
    // declares a prefix its parent already declared. Both transcripts
    // are Windows' own, measured on the same documents.
    reset(rec);
    c.hr(parse_text(reader, WORKBOOK_ROOT), S_OK)?;
    transcript(c, rec, WORKBOOK_ROOT_TRANSCRIPT)?;
    // Its five attributes are in two namespaces, so they came at two
    // addresses and not five: the four declarations share the one
    // string for the XML namespace, as they do on Windows.
    // SAFETY: the recorder is alive and no parse is in flight.
    c.eq(u64::from(unsafe { (*rec).uri_addresses }), 2)?;

    reset(rec);
    c.hr(parse_text(reader, WORKBOOK_NESTED), S_OK)?;
    transcript(c, rec, WORKBOOK_NESTED_TRANSCRIPT)?;

    // A default namespace, and xml: resolved: the declaration is an
    // attribute with an empty local name.
    reset(rec);
    c.hr(parse_text(reader, "<r xmlns=\"urn:D\" xml:lang=\"en\" d=\"1\"/>"), S_OK)?;
    transcript(
        c,
        rec,
        "locator@1:0\n\
         startDocument@1:0\n\
         prefix(|urn:D)@1:38\n\
         start(urn:D|r|r)[xml:lang|http://www.w3.org/XML/1998/namespace|lang|en|CDATA]\
         [d||d|1|CDATA][xmlns|http://www.w3.org/2000/xmlns/||urn:D|CDATA]@1:38\n\
         end(urn:D|r|r)@1:38\n\
         endPrefix()@1:38\n\
         endDocument@1:38\n",
    )?;

    // Two prefixes on one element: endPrefixMapping comes in the order
    // they were declared, after the element's end.
    reset(rec);
    c.hr(parse_text(reader, "<r xmlns:a=\"urn:A\" xmlns:b=\"urn:B\"><a:c/></r>"), S_OK)?;
    transcript(
        c,
        rec,
        "locator@1:0\n\
         startDocument@1:0\n\
         prefix(a|urn:A)@1:35\n\
         prefix(b|urn:B)@1:35\n\
         start(|r|r)[xmlns:a|http://www.w3.org/2000/xmlns/||urn:A|CDATA]\
         [xmlns:b|http://www.w3.org/2000/xmlns/||urn:B|CDATA]@1:35\n\
         start(urn:A|c|a:c)@1:41\n\
         end(urn:A|c|a:c)@1:41\n\
         end(|r|r)@1:45\n\
         endPrefix(a)@1:45\n\
         endPrefix(b)@1:45\n\
         endDocument@1:45\n",
    )?;

    // With namespace-prefixes off the declarations leave the list and
    // the ordinary attributes keep document order.
    let prefixes = Wide::new("http://xml.org/sax/features/namespace-prefixes");
    c.hr(
        call!(reader, PUT_FEATURE, fn(*const u16, i16) -> HResult, prefixes.0, VARIANT_FALSE),
        S_OK,
    )?;
    reset(rec);
    c.hr(parse_text(reader, "<r xmlns:p=\"urn:P\" p:q=\"v\" d=\"1\"/>"), S_OK)?;
    transcript(
        c,
        rec,
        "locator@1:0\n\
         startDocument@1:0\n\
         prefix(p|urn:P)@1:34\n\
         start(|r|r)[p:q|urn:P|q|v|CDATA][d||d|1|CDATA]@1:34\n\
         end(|r|r)@1:34\n\
         endPrefix(p)@1:34\n\
         endDocument@1:34\n",
    )?;
    c.hr(
        call!(reader, PUT_FEATURE, fn(*const u16, i16) -> HResult, prefixes.0, VARIANT_TRUE),
        S_OK,
    )?;

    codes(c, reader, rec)?;

    // What parse makes of a VARIANT that holds no document.
    c.hr(call!(reader, PARSE, fn(Variant) -> HResult, Variant::empty()), E_INVALIDARG)?;
    c.hr(call!(reader, PARSE, fn(Variant) -> HResult, Variant::i4(7)), E_INVALIDARG)?;
    let null_bstr = Variant { vt: VT_BSTR, reserved: [0; 3], value: [0; 2] };
    c.code(call!(reader, PARSE, fn(Variant) -> HResult, null_bstr), 0xc00c_ee3au32 as i32)?;
    // A URL is a load. Windows' reader goes and fetches it (a name
    // that cannot resolve, so what comes back is its loader's error);
    // this one loads nothing and answers E_NOTIMPL with a ledger row.
    // Recorded, not asserted, because the two differ.
    let url_name = Wide::new("http://example.invalid/x.xml");
    info_hr("parseURL", call!(reader, PARSE_URL, fn(*const u16) -> HResult, url_name.0));

    // The handlers go when the reader does.
    c.hr(call!(reader, PUT_CONTENT_HANDLER, fn(Obj) -> HResult, null_mut()), S_OK)?;
    c.hr(call!(reader, PUT_ERROR_HANDLER, fn(Obj) -> HResult, null_mut()), S_OK)?;
    release(reader);
    c.ok(heaps_valid(), 0)
}

/// The code each kind of malformed document ends in, measured one by
/// one on Windows. A mismatch records itself and the run goes on, so one
/// run reports every code that differs.
fn codes(c: &mut Checks, reader: Obj, rec: *mut Recorder) -> Result<(), u32> {
    const CASES: [(&str, u32); 22] = [
        ("<a><<b></b></a>", 0xc00c_ee61),
        ("<a>", 0xc00c_ee01),
        ("<a x=\"1\"y=\"2\"/>", 0xc00c_ee21),
        ("<a>&amp</a>", 0xc00c_ee22),
        ("<a x \"1\"/>", 0xc00c_ee25),
        ("<a x=1/>", 0xc00c_ee24),
        ("<a x=\"<\"/>", 0xc00c_ee26),
        ("<", 0xc00c_ee01),
        ("</a>", 0xc00c_ee61),
        ("<a><!-- x</a>", 0xc00c_ee2f),
        ("<a><![CDATA[x</a>", 0xc00c_ee2e),
        ("<a><?p x</a>", 0xc00c_ee4a),
        ("", 0xc00c_ee3a),
        ("<!-- c -->", 0xc00c_ee3a),
        ("<a/><b/>", 0xc00c_ee3a),
        ("<a><b></a>", 0xc00c_ee3b),
        ("<a x=\"1\" x=\"2\"/>", 0xc00c_ee3c),
        ("<!-- c --><?xml version=\"1.0\"?><a/>", 0xc00c_ee3d),
        ("<a>&foo;</a>", 0xc00c_ee47),
        ("<!DOCTYPE d><d/>", 0xc00c_ee4e),
        ("<a:b/>", 0xc00c_ee65),
        ("<a xmlns:p=\"\"/>", 0xc00c_ee66),
    ];
    for (doc, want) in CASES {
        reset(rec);
        let hr = parse_text(reader, doc);
        c.code(hr, want as i32)?;
        // fatalError carries the same code, and no endDocument follows
        // it (measured).
        // SAFETY: the recorder is alive and no call is in flight.
        let text = unsafe { (*rec).text() };
        c.note(contains(text, b"fatal("), text.len() as u64)?;
        c.note(!contains(text, b"endDocument"), text.len() as u64)?;
    }
    Ok(())
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.len() > hay.len() {
        return false;
    }
    (0..=hay.len() - needle.len()).any(|i| &hay[i..i + needle.len()] == needle)
}
