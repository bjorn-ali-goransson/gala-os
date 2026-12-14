//! MXXMLWriter 6.0 (`CLSID_MXXMLWriter60`, {88D96A0F-F192-11D4-A65F-...}):
//! MSXML's SAX writer, which turns the calls a SAX source makes into
//! XML. Word's start-up asks ole32 for this class and dies of the
//! refusal, the way it died of NetworkListManager, WMI's locator and the
//! Text Services Framework's thread manager before it (ROADMAP OF).
//!
//! Every expected value here was measured on Windows first. The
//! serialization is the contract, and it is exact:
//!
//! - A fresh writer's output is a BSTR (VT_BSTR, empty), its encoding is
//!   "UTF-16", its version "1.0", byteOrderMark is TRUE and indent,
//!   standalone, omitXMLDeclaration and disableOutputEscaping are FALSE.
//! - startDocument writes
//!   `<?xml version="1.0" encoding="UTF-16" standalone="no"?>` and CRLF.
//!   The encoding attribute is written only while the encoding is
//!   UTF-16: with any other (UTF-8, windows-1252) it is left out
//!   altogether, because the output is a UTF-16 buffer and naming
//!   another encoding in it would be a lie. An empty encoding is
//!   ignored. standalone TRUE makes it `standalone="yes"`, and the
//!   version is written as given.
//! - Text escapes `&`, `<` and `>`; an attribute value escapes those and
//!   `"` as well; a tab is left as it is. An element closed with nothing
//!   between is written `<tag/>`.
//! - startPrefixMapping writes nothing at all: the qname is used as the
//!   source gave it, and a program that wants an xmlns attribute passes
//!   one.
//! - With indent on, a child goes on its own line, indented one tab per
//!   level, with CRLF; an element holding text stays on one line.
//! - A comment is `<!-- ... -->` and a processing instruction `<?target
//!   data?>`, each followed by CRLF; between startCDATA and endCDATA
//!   text is wrapped in `<![CDATA[...]]>` and nothing in it is escaped.
//! - endDocument does not close an element the source left open, and
//!   putting an empty VARIANT in `output` empties the buffer.
//!
//! The attributes come from a stub ISAXAttributes below, because that is
//! what a SAX source hands the writer; gala's answers are in
//! ARCHITECTURE "MSXML 6".

use core::ffi::c_void;
use core::ptr::null_mut;

use super::*;

const E_POINTER: HResult = 0x8000_4003u32 as i32;
const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
const E_NOTIMPL: HResult = 0x8000_4001u32 as i32;

const CLSID_MXXMLWRITER60: Guid =
    guid(0x88d9_6a0f, 0xf192, 0x11d4, [0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5]);
const IID_IMXWRITER: Guid =
    guid(0x4d7f_f4ba, 0x1565, 0x4ea8, [0x94, 0xe1, 0x6e, 0x72, 0x4a, 0x46, 0xf9, 0x8d]);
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
const IID_IMXATTRIBUTES: Guid =
    guid(0xf10d_27cc, 0x3ec0, 0x415c, [0x8e, 0xd8, 0x77, 0xab, 0x1c, 0x5e, 0x72, 0x62]);
const IID_IMARSHAL: Guid = guid(3, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);

// IMXWriter's slots (msxml2.h's order; IDispatch's four come first).
const PUT_OUTPUT: usize = 7;
const GET_OUTPUT: usize = 8;
const PUT_ENCODING: usize = 9;
const GET_ENCODING: usize = 10;
const GET_BYTE_ORDER_MARK: usize = 12;
const PUT_INDENT: usize = 13;
const GET_INDENT: usize = 14;
const PUT_STANDALONE: usize = 15;
const GET_STANDALONE: usize = 16;
const PUT_OMIT_DECLARATION: usize = 17;
const GET_OMIT_DECLARATION: usize = 18;
const PUT_VERSION: usize = 19;
const GET_VERSION: usize = 20;
const GET_DISABLE_ESCAPING: usize = 22;
const FLUSH: usize = 23;

// ISAXContentHandler's slots.
const START_DOCUMENT: usize = 4;
const END_DOCUMENT: usize = 5;
const START_PREFIX_MAPPING: usize = 6;
const END_PREFIX_MAPPING: usize = 7;
const START_ELEMENT: usize = 8;
const END_ELEMENT: usize = 9;
const CHARACTERS: usize = 10;
const PROCESSING_INSTRUCTION: usize = 12;

// ISAXLexicalHandler's slots.
const START_CDATA: usize = 7;
const END_CDATA: usize = 8;
const COMMENT: usize = 9;

// IClassFactory's.
const LOCK_SERVER: usize = 4;

/// A stub ISAXAttributes: what a SAX source hands the writer. It answers
/// the three calls the writer makes of it (how many, the qname, the
/// value) and E_NOTIMPL for the lookups by name, which no writer needs.
/// A vtable of our own: a static of function pointers needs a wrapper
/// to be shared, as the DLLs' own `VTable` is.
#[repr(C)]
struct AttrsVTable([*const (); 16]);
// SAFETY: function pointers only.
unsafe impl Sync for AttrsVTable {}

#[repr(C)]
struct Attrs {
    vtable: *const AttrsVTable,
    /// (text, length) for each attribute, qname then value.
    items: [(Bstr, i32); 4],
    count: i32,
}

/// The empty string the writer is given for a URI and a local name.
static EMPTY: [u16; 1] = [0];

extern "system" fn attrs_query(this: Obj, _riid: *const Guid, out: *mut Obj) -> HResult {
    // SAFETY: the caller's output.
    unsafe { *out = this };
    S_OK
}
extern "system" fn attrs_add_ref(_this: Obj) -> u32 {
    2
}
extern "system" fn attrs_release(_this: Obj) -> u32 {
    1
}
extern "system" fn attrs_length(this: Obj, out: *mut i32) -> HResult {
    // SAFETY: our own object and the caller's output.
    unsafe { *out = (*this.cast::<Attrs>()).count };
    S_OK
}
extern "system" fn attrs_empty(
    _this: Obj,
    _index: i32,
    text: *mut *const u16,
    len: *mut i32,
) -> HResult {
    // SAFETY: the caller's outputs.
    unsafe {
        *text = EMPTY.as_ptr();
        *len = 0;
    }
    S_OK
}
/// getQName and getLocalName: the name as the source has it.
extern "system" fn attrs_qname(
    this: Obj,
    index: i32,
    text: *mut *const u16,
    len: *mut i32,
) -> HResult {
    // SAFETY: our own object and the caller's outputs.
    unsafe {
        let (s, n) = (*this.cast::<Attrs>()).items[(index as usize) * 2];
        *text = s;
        *len = n;
    }
    S_OK
}
extern "system" fn attrs_value(
    this: Obj,
    index: i32,
    text: *mut *const u16,
    len: *mut i32,
) -> HResult {
    // SAFETY: our own object and the caller's outputs.
    unsafe {
        let (s, n) = (*this.cast::<Attrs>()).items[(index as usize) * 2 + 1];
        *text = s;
        *len = n;
    }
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
    attrs_empty(this, index, uri, uri_len);
    attrs_qname(this, index, local, local_len);
    attrs_qname(this, index, qname, qname_len)
}
extern "system" fn attrs_not_implemented() -> HResult {
    E_NOTIMPL
}

static ATTRS_VTABLE: AttrsVTable = AttrsVTable([
    attrs_query as *const (),
    attrs_add_ref as *const (),
    attrs_release as *const (),
    attrs_length as *const (),
    attrs_empty as *const (),
    attrs_qname as *const (),
    attrs_qname as *const (),
    attrs_name as *const (),
    attrs_not_implemented as *const (),
    attrs_not_implemented as *const (),
    attrs_not_implemented as *const (),
    attrs_not_implemented as *const (),
    attrs_not_implemented as *const (),
    attrs_value as *const (),
    attrs_not_implemented as *const (),
    attrs_not_implemented as *const (),
]);

/// How many characters a BSTR holds (it is NUL-terminated as well as
/// counted, and the writer is given the count).
fn wide_len(s: Bstr) -> i32 {
    let mut n = 0;
    // SAFETY: a NUL-terminated string this program made.
    while unsafe { *s.add(n) } != 0 {
        n += 1;
    }
    n as i32
}

/// A writer, asked for IMXWriter.
fn new_writer(c: &mut Checks) -> Result<Obj, u32> {
    let mut w: Obj = null_mut();
    // SAFETY: valid GUIDs and output.
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_MXXMLWRITER60,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IMXWRITER,
            &mut w,
        )
    };
    c.hr(hr, S_OK)?;
    c.ok(!w.is_null(), 0)?;
    Ok(w)
}

/// The writer's content handler.
fn content_handler(c: &mut Checks, w: Obj) -> Result<Obj, u32> {
    let mut h: Obj = null_mut();
    c.hr(
        call!(
            w,
            QUERY_INTERFACE,
            fn(*const Guid, *mut Obj) -> HResult,
            &IID_ISAXCONTENTHANDLER,
            &mut h
        ),
        S_OK,
    )?;
    c.ok(!h.is_null(), 0)?;
    Ok(h)
}

/// What the writer has written so far. A mismatch prints both strings
/// and is reported at the call's own line, so the log says which
/// serialization went wrong and how (`#[track_caller]`).
#[track_caller]
fn output_is(c: &mut Checks, w: Obj, want: &str) -> Result<(), u32> {
    let mut v = Variant::empty();
    c.hr(call!(w, GET_OUTPUT, fn(*mut Variant) -> HResult, &mut v), S_OK)?;
    c.ok(v.vt == VT_BSTR, u64::from(v.vt))?;
    let text = v.value[0] as Bstr;
    let same = bstr_is(text, want);
    if !same {
        Line::new().s(NAME.as_bytes()).s(b": the writer wrote ").bstr(text).print();
        Line::new()
            .s(NAME.as_bytes())
            .s(b": it should have written \"")
            .s(want.as_bytes())
            .s(b"\"\r\n")
            .print();
    }
    c.ok(same, 0)?;
    v.clear();
    Ok(())
}

/// A whole element with text in it, as a SAX source writes one.
fn element(c: &mut Checks, h: Obj, name: &str, text: &str, attrs: Obj) -> Result<(), u32> {
    let n = Wide::new(name);
    let t = Wide::new(text);
    c.hr(
        call!(
            h,
            START_ELEMENT,
            fn(*const u16, i32, *const u16, i32, *const u16, i32, Obj) -> HResult,
            EMPTY.as_ptr(),
            0,
            EMPTY.as_ptr(),
            0,
            n.0,
            wide_len(n.0),
            attrs
        ),
        S_OK,
    )?;
    if !text.is_empty() {
        c.hr(call!(h, CHARACTERS, fn(*const u16, i32) -> HResult, t.0, wide_len(t.0)), S_OK)?;
    }
    c.hr(
        call!(
            h,
            END_ELEMENT,
            fn(*const u16, i32, *const u16, i32, *const u16, i32) -> HResult,
            EMPTY.as_ptr(),
            0,
            EMPTY.as_ptr(),
            0,
            n.0,
            wide_len(n.0)
        ),
        S_OK,
    )
}

pub fn writer(c: &mut Checks) -> Result<(), u32> {
    // The class object: in-process, and a factory that is not a writer.
    let mut factory: Obj = null_mut();
    // SAFETY: valid GUIDs and output.
    c.hr(
        unsafe {
            CoGetClassObject(
                &CLSID_MXXMLWRITER60,
                CLSCTX_INPROC_SERVER,
                null_mut(),
                &IID_ICLASSFACTORY,
                &mut factory,
            )
        },
        S_OK,
    )?;
    c.ok(!factory.is_null(), 0)?;
    let mut nothing: Obj = null_mut();
    c.hr(
        call!(
            factory,
            QUERY_INTERFACE,
            fn(*const Guid, *mut Obj) -> HResult,
            &IID_IMXWRITER,
            &mut nothing
        ),
        E_NOINTERFACE,
    )?;
    c.ok(nothing.is_null(), 0)?;
    c.hr(call!(factory, LOCK_SERVER, fn(i32) -> HResult, 1), S_OK)?;
    c.hr(call!(factory, LOCK_SERVER, fn(i32) -> HResult, 0), S_OK)?;
    release(factory);

    let w = new_writer(c)?;
    let other = new_writer(c)?;
    c.ok(other != w, other as u64)?;
    release(other);

    // What it answers.
    for iid in [
        &IID_IUNKNOWN,
        &IID_IDISPATCH,
        &IID_ISAXCONTENTHANDLER,
        &IID_ISAXERRORHANDLER,
        &IID_ISAXDTDHANDLER,
        &IID_ISAXLEXICALHANDLER,
        &IID_ISAXDECLHANDLER,
        &IID_IVBSAXCONTENTHANDLER,
    ] {
        let mut got: Obj = null_mut();
        c.hr(call!(w, QUERY_INTERFACE, fn(*const Guid, *mut Obj) -> HResult, iid, &mut got), S_OK)?;
        c.ok(!got.is_null(), 0)?;
        release(got);
    }
    for iid in [&IID_IMXATTRIBUTES, &IID_IMARSHAL] {
        let mut got: Obj = null_mut();
        c.hr(
            call!(w, QUERY_INTERFACE, fn(*const Guid, *mut Obj) -> HResult, iid, &mut got),
            E_NOINTERFACE,
        )?;
        c.ok(got.is_null(), 0)?;
    }

    // What it starts with.
    let mut text: Bstr = null_mut();
    c.hr(call!(w, GET_ENCODING, fn(*mut Bstr) -> HResult, &mut text), S_OK)?;
    c.ok(bstr_is(text, "UTF-16"), 0)?;
    // SAFETY: a BSTR the writer handed over.
    unsafe { SysFreeString(text) };
    text = null_mut();
    c.hr(call!(w, GET_VERSION, fn(*mut Bstr) -> HResult, &mut text), S_OK)?;
    c.ok(bstr_is(text, "1.0"), 0)?;
    // SAFETY: as above.
    unsafe { SysFreeString(text) };
    for (slot, want) in [
        (GET_INDENT, VARIANT_FALSE),
        (GET_STANDALONE, VARIANT_FALSE),
        (GET_OMIT_DECLARATION, VARIANT_FALSE),
        (GET_BYTE_ORDER_MARK, VARIANT_TRUE),
        (GET_DISABLE_ESCAPING, VARIANT_FALSE),
    ] {
        let mut value: i16 = 2;
        c.hr(call!(w, slot, fn(*mut i16) -> HResult, &mut value), S_OK)?;
        c.ok(value == want, value as u64)?;
    }
    output_is(c, w, "")?;
    c.hr(call!(w, GET_ENCODING, fn(*mut Bstr) -> HResult, null_mut()), E_POINTER)?;
    c.hr(call!(w, FLUSH, fn() -> HResult,), S_OK)?;

    // A document, and what text escaping does.
    let h = content_handler(c, w)?;
    c.hr(call!(h, START_DOCUMENT, fn() -> HResult,), S_OK)?;
    element(c, h, "greeting", "hello & <bye>", null_mut())?;
    c.hr(call!(h, END_DOCUMENT, fn() -> HResult,), S_OK)?;
    output_is(
        c,
        w,
        "<?xml version=\"1.0\" encoding=\"UTF-16\" standalone=\"no\"?>\r\n\
         <greeting>hello &amp; &lt;bye&gt;</greeting>",
    )?;
    // An empty VARIANT empties the buffer, which is how a program reuses
    // a writer.
    c.hr(call!(w, PUT_OUTPUT, fn(Variant) -> HResult, Variant::empty()), S_OK)?;
    output_is(c, w, "")?;
    release(h);
    release(w);

    // Attributes, and what an attribute value escapes.
    {
        let w = new_writer(c)?;
        let h = content_handler(c, w)?;
        let id = Wide::new("id");
        let seven = Wide::new("7");
        let note = Wide::new("note");
        let value = Wide::new("a \"quoted\" & <marked> one\twith a tab");
        let mut attrs = Attrs {
            vtable: &ATTRS_VTABLE,
            items: [
                (id.0, wide_len(id.0)),
                (seven.0, wide_len(seven.0)),
                (note.0, wide_len(note.0)),
                (value.0, wide_len(value.0)),
            ],
            count: 2,
        };
        let as_object = (&raw mut attrs).cast::<c_void>();
        c.hr(call!(h, START_DOCUMENT, fn() -> HResult,), S_OK)?;
        let row = Wide::new("row");
        c.hr(
            call!(
                h,
                START_ELEMENT,
                fn(*const u16, i32, *const u16, i32, *const u16, i32, Obj) -> HResult,
                EMPTY.as_ptr(),
                0,
                EMPTY.as_ptr(),
                0,
                row.0,
                3,
                as_object
            ),
            S_OK,
        )?;
        c.hr(
            call!(
                h,
                END_ELEMENT,
                fn(*const u16, i32, *const u16, i32, *const u16, i32) -> HResult,
                EMPTY.as_ptr(),
                0,
                EMPTY.as_ptr(),
                0,
                row.0,
                3
            ),
            S_OK,
        )?;
        c.hr(call!(h, END_DOCUMENT, fn() -> HResult,), S_OK)?;
        output_is(
            c,
            w,
            "<?xml version=\"1.0\" encoding=\"UTF-16\" standalone=\"no\"?>\r\n\
             <row id=\"7\" note=\"a &quot;quoted&quot; &amp; &lt;marked&gt; one\twith a tab\"/>",
        )?;
        release(h);
        release(w);
    }

    // A prefix mapping writes nothing: the qname is used as it came.
    {
        let w = new_writer(c)?;
        let h = content_handler(c, w)?;
        let prefix = Wide::new("w");
        let uri = Wide::new("urn:example:word");
        let qname = Wide::new("w:p");
        let local = Wide::new("p");
        let body = Wide::new("text");
        c.hr(call!(h, START_DOCUMENT, fn() -> HResult,), S_OK)?;
        c.hr(
            call!(
                h,
                START_PREFIX_MAPPING,
                fn(*const u16, i32, *const u16, i32) -> HResult,
                prefix.0,
                1,
                uri.0,
                16
            ),
            S_OK,
        )?;
        c.hr(
            call!(
                h,
                START_ELEMENT,
                fn(*const u16, i32, *const u16, i32, *const u16, i32, Obj) -> HResult,
                uri.0,
                16,
                local.0,
                1,
                qname.0,
                3,
                null_mut()
            ),
            S_OK,
        )?;
        c.hr(call!(h, CHARACTERS, fn(*const u16, i32) -> HResult, body.0, 4), S_OK)?;
        c.hr(
            call!(
                h,
                END_ELEMENT,
                fn(*const u16, i32, *const u16, i32, *const u16, i32) -> HResult,
                uri.0,
                16,
                local.0,
                1,
                qname.0,
                3
            ),
            S_OK,
        )?;
        c.hr(call!(h, END_PREFIX_MAPPING, fn(*const u16, i32) -> HResult, prefix.0, 1), S_OK)?;
        c.hr(call!(h, END_DOCUMENT, fn() -> HResult,), S_OK)?;
        output_is(
            c,
            w,
            "<?xml version=\"1.0\" encoding=\"UTF-16\" standalone=\"no\"?>\r\n\
             <w:p>text</w:p>",
        )?;
        release(h);
        release(w);
    }

    // Indenting: a child on its own line, one tab per level, and an
    // element holding text on one line.
    {
        let w = new_writer(c)?;
        let h = content_handler(c, w)?;
        c.hr(call!(w, PUT_INDENT, fn(i16) -> HResult, VARIANT_TRUE), S_OK)?;
        let mut value: i16 = 0;
        c.hr(call!(w, GET_INDENT, fn(*mut i16) -> HResult, &mut value), S_OK)?;
        c.ok(value == VARIANT_TRUE, value as u64)?;
        let outer = Wide::new("outer");
        c.hr(call!(h, START_DOCUMENT, fn() -> HResult,), S_OK)?;
        c.hr(
            call!(
                h,
                START_ELEMENT,
                fn(*const u16, i32, *const u16, i32, *const u16, i32, Obj) -> HResult,
                EMPTY.as_ptr(),
                0,
                EMPTY.as_ptr(),
                0,
                outer.0,
                5,
                null_mut()
            ),
            S_OK,
        )?;
        element(c, h, "inner", "", null_mut())?;
        element(c, h, "text", "inside", null_mut())?;
        c.hr(
            call!(
                h,
                END_ELEMENT,
                fn(*const u16, i32, *const u16, i32, *const u16, i32) -> HResult,
                EMPTY.as_ptr(),
                0,
                EMPTY.as_ptr(),
                0,
                outer.0,
                5
            ),
            S_OK,
        )?;
        c.hr(call!(h, END_DOCUMENT, fn() -> HResult,), S_OK)?;
        output_is(
            c,
            w,
            "<?xml version=\"1.0\" encoding=\"UTF-16\" standalone=\"no\"?>\r\n\
             <outer>\r\n\t<inner/>\r\n\t<text>inside</text>\r\n</outer>",
        )?;
        release(h);
        release(w);
    }

    // A comment, a processing instruction and a CDATA section.
    {
        let w = new_writer(c)?;
        let h = content_handler(c, w)?;
        let mut lex: Obj = null_mut();
        c.hr(
            call!(
                w,
                QUERY_INTERFACE,
                fn(*const Guid, *mut Obj) -> HResult,
                &IID_ISAXLEXICALHANDLER,
                &mut lex
            ),
            S_OK,
        )?;
        let note = Wide::new(" a note ");
        let target = Wide::new("target");
        let data = Wide::new("data");
        let inside = Wide::new("a < b");
        let d = Wide::new("d");
        c.hr(call!(h, START_DOCUMENT, fn() -> HResult,), S_OK)?;
        c.hr(call!(lex, COMMENT, fn(*const u16, i32) -> HResult, note.0, 8), S_OK)?;
        c.hr(
            call!(
                h,
                PROCESSING_INSTRUCTION,
                fn(*const u16, i32, *const u16, i32) -> HResult,
                target.0,
                6,
                data.0,
                4
            ),
            S_OK,
        )?;
        c.hr(
            call!(
                h,
                START_ELEMENT,
                fn(*const u16, i32, *const u16, i32, *const u16, i32, Obj) -> HResult,
                EMPTY.as_ptr(),
                0,
                EMPTY.as_ptr(),
                0,
                d.0,
                1,
                null_mut()
            ),
            S_OK,
        )?;
        c.hr(call!(lex, START_CDATA, fn() -> HResult,), S_OK)?;
        c.hr(call!(h, CHARACTERS, fn(*const u16, i32) -> HResult, inside.0, 5), S_OK)?;
        c.hr(call!(lex, END_CDATA, fn() -> HResult,), S_OK)?;
        c.hr(
            call!(
                h,
                END_ELEMENT,
                fn(*const u16, i32, *const u16, i32, *const u16, i32) -> HResult,
                EMPTY.as_ptr(),
                0,
                EMPTY.as_ptr(),
                0,
                d.0,
                1
            ),
            S_OK,
        )?;
        c.hr(call!(h, END_DOCUMENT, fn() -> HResult,), S_OK)?;
        output_is(
            c,
            w,
            "<?xml version=\"1.0\" encoding=\"UTF-16\" standalone=\"no\"?>\r\n\
             <!-- a note -->\r\n<?target data?>\r\n<d><![CDATA[a < b]]></d>",
        )?;
        release(lex);
        release(h);
        release(w);
    }

    // The declaration, one property at a time.
    for (set, want) in [
        ("encoding UTF-8", "<?xml version=\"1.0\" standalone=\"no\"?>\r\n"),
        ("encoding windows-1252", "<?xml version=\"1.0\" standalone=\"no\"?>\r\n"),
        ("encoding empty", "<?xml version=\"1.0\" encoding=\"UTF-16\" standalone=\"no\"?>\r\n"),
        ("standalone", "<?xml version=\"1.0\" encoding=\"UTF-16\" standalone=\"yes\"?>\r\n"),
        ("version 1.1", "<?xml version=\"1.1\" encoding=\"UTF-16\" standalone=\"no\"?>\r\n"),
    ] {
        let w = new_writer(c)?;
        let h = content_handler(c, w)?;
        match set {
            "encoding UTF-8" => {
                let v = Wide::new("UTF-8");
                c.hr(call!(w, PUT_ENCODING, fn(Bstr) -> HResult, v.0), S_OK)?;
            }
            "encoding windows-1252" => {
                let v = Wide::new("windows-1252");
                c.hr(call!(w, PUT_ENCODING, fn(Bstr) -> HResult, v.0), S_OK)?;
            }
            "encoding empty" => {
                let v = Wide::new("");
                c.hr(call!(w, PUT_ENCODING, fn(Bstr) -> HResult, v.0), S_OK)?;
            }
            "standalone" => {
                c.hr(call!(w, PUT_STANDALONE, fn(i16) -> HResult, VARIANT_TRUE), S_OK)?;
            }
            _ => {
                let v = Wide::new("1.1");
                c.hr(call!(w, PUT_VERSION, fn(Bstr) -> HResult, v.0), S_OK)?;
            }
        }
        c.hr(call!(h, START_DOCUMENT, fn() -> HResult,), S_OK)?;
        c.hr(call!(h, END_DOCUMENT, fn() -> HResult,), S_OK)?;
        output_is(c, w, want)?;
        release(h);
        release(w);
    }

    // No declaration at all, and an element the source never closed.
    {
        let w = new_writer(c)?;
        let h = content_handler(c, w)?;
        c.hr(call!(w, PUT_OMIT_DECLARATION, fn(i16) -> HResult, VARIANT_TRUE), S_OK)?;
        c.hr(call!(h, START_DOCUMENT, fn() -> HResult,), S_OK)?;
        element(c, h, "bare", "", null_mut())?;
        c.hr(call!(h, END_DOCUMENT, fn() -> HResult,), S_OK)?;
        output_is(c, w, "<bare/>")?;
        release(h);
        release(w);

        let w = new_writer(c)?;
        let h = content_handler(c, w)?;
        c.hr(call!(w, PUT_OMIT_DECLARATION, fn(i16) -> HResult, VARIANT_TRUE), S_OK)?;
        let a = Wide::new("a");
        c.hr(call!(h, START_DOCUMENT, fn() -> HResult,), S_OK)?;
        c.hr(
            call!(
                h,
                START_ELEMENT,
                fn(*const u16, i32, *const u16, i32, *const u16, i32, Obj) -> HResult,
                EMPTY.as_ptr(),
                0,
                EMPTY.as_ptr(),
                0,
                a.0,
                1,
                null_mut()
            ),
            S_OK,
        )?;
        output_is(c, w, "<a>")?;
        c.hr(call!(h, END_DOCUMENT, fn() -> HResult,), S_OK)?;
        output_is(c, w, "<a>")?;
        release(h);
        release(w);
    }
    Ok(())
}
