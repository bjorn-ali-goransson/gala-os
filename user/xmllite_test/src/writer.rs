//! XmlLite's writer (xmllite.dll's `CreateXmlWriter`, `IXmlWriter` and
//! the two output creators), as Windows answers it. Word delay-loads
//! `CreateXmlWriter` and then
//! `CreateXmlWriterOutputWithEncodingName`, and ends on 0xc06d007f
//! without either (ROADMAP OF), as it did without the reader.
//!
//! The output is this program's own stream, which keeps the bytes and
//! records every method it is called on, one bit per vtable slot.
//! Everything but QueryInterface, AddRef, Release, Write and Commit
//! answers E_NOTIMPL, so what the writer asks of a stream is a result of
//! the run (the `out` line) and not a guess: a program may hand it a
//! stream that can only write.
//!
//! Every case prints what it left on the stream as a `doc` line, whether
//! or not the bytes match, and is then checked byte for byte against
//! what Windows wrote. Measured, all of it:
//! - the object: a wrong IID is E_NOINTERFACE with the out pointer
//!   NULLed, no out pointer at all is E_INVALIDARG, and the writer is an
//!   IUnknown and an IXmlWriter and nothing else;
//! - the properties: MultiLanguage 0, Indent 0, ByteOrderMark 1,
//!   OmitXmlDeclaration 0, ConformanceLevel 2 and an undocumented fifth
//!   that reads 0, while a sixth is E_NOTIMPL both ways and leaves the
//!   out value alone; nowhere to put the answer is E_INVALIDARG; and a
//!   property set once bytes have been written is E_ACCESSDENIED, so a
//!   program sets them before the first write and not after;
//! - the output: a write before SetOutput is E_UNEXPECTED while Flush is
//!   S_OK, SetOutput(NULL) is S_OK and leaves it that way, an object that
//!   is no stream is E_NOINTERFACE and keeps no reference, and either
//!   IStream or ISequentialStream alone is enough;
//! - the bytes: the declaration, an empty element, a full end element,
//!   what indenting looks like, what an attribute value escapes and what
//!   text escapes, the character and entity references, and that nothing
//!   reaches the stream until Flush, WriteEndDocument or Release -- which
//!   closes what is open, where Flush does not and will write half a
//!   start tag;
//! - every call a writer refuses, with the code Windows answers, and
//!   which of those refusals leave the writer dead;
//! - the output object both creators make: what they refuse (and that a
//!   refusal leaves the stream untouched, not even AddRef'd), that the
//!   object answers only IUnknown and an IID of its own -- and that
//!   what the IID of its own hands back is no IUnknown, so a caller
//!   cannot let go of it -- whose reference is whose, and that an output
//!   is shared between writers rather than owned by one;
//! - what the declaration says, which is the one thing an
//!   implementation cannot work out for itself: a name is echoed
//!   verbatim, case and all, while a code page has a canonical name;
//! - the mark, which belongs to SetOutput and not to the output, so the
//!   same output set twice writes a second one mid-stream;
//! - the encodings that work -- the nine Windows code pages, the nine
//!   ISO ones, us-ascii, UTF-8, UTF-16 and UCS-4 -- what each of them
//!   escapes, and that an encoding XmlLite does not know is S_OK at
//!   create and MX_E_ENCODING at every write;
//! - and the failure rule no documentation gives: a character the
//!   encoding cannot write where no reference is allowed is S_OK at the
//!   write, and the encoder dies on it -- the hand-over that reaches it
//!   is E_FAIL and writes nothing, the next writes what was encoded
//!   before it, nothing is ever written after it, and a new output
//!   brings the writer back whole.
//!
//! Three slots take an `IXmlReader` (WriteAttributes, WriteNode and
//! WriteNodeShallow) and are not measured here; gala's writer records
//! them as the gap they are.

use core::cell::UnsafeCell;
use core::ptr::null_mut;

use crate::props::Spy;
use crate::used;
use crate::{Checks, Guid, HResult, Line, Obj, StreamVtable, Wide};
use crate::{CreateXmlReader, Stream, string as read_string};
use crate::{E_NOINTERFACE, E_NOTIMPL, NAME, RELEASE, S_OK};
use crate::{GET_LOCAL_NAME, GET_VALUE, MOVE_TO_ELEMENT};
use crate::{GET_NODE_TYPE, IS_EOF, NODE_END_ELEMENT, NODE_PI, wstr_is};
use crate::{IID_ISEQUENTIAL_STREAM, IID_ISTREAM, IID_IUNKNOWN, IID_IXML_READER};
use crate::{MOVE_TO_ATTRIBUTE_BY_NAME, NODE_ELEMENT, NODE_TEXT, READ, S_FALSE, SET_INPUT};

#[link(name = "xmllite", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateXmlWriter(iid: *const Guid, out: *mut Obj, malloc: Obj) -> HResult;
    fn CreateXmlWriterOutputWithEncodingName(
        stream: Obj,
        malloc: Obj,
        encoding: *const u16,
        out: *mut Obj,
    ) -> HResult;
    fn CreateXmlWriterOutputWithEncodingCodePage(
        stream: Obj,
        malloc: Obj,
        codepage: u32,
        out: *mut Obj,
    ) -> HResult;
}

const E_INVALIDARG: HResult = 0x8007_0057u32 as HResult;
const E_ACCESSDENIED: HResult = 0x8007_0005u32 as HResult;
const E_UNEXPECTED: HResult = 0x8000_ffffu32 as HResult;
/// What a hand-over answers once the encoder has met a character the
/// encoding cannot write.
const E_FAIL: HResult = 0x8000_4005u32 as HResult;
/// What every write answers when the encoding is not one XmlLite knows.
const MX_E_ENCODING: HResult = 0xc00c_ee02u32 as HResult;

// The writer's own codes, from xmllite.h.
const WR_E_NONWHITESPACE: HResult = 0xc00c_ef01u32 as HResult;
const WR_E_NSPREFIXDECLARED: HResult = 0xc00c_ef02u32 as HResult;
const WR_E_NSPREFIXWITHEMPTYNSURI: HResult = 0xc00c_ef03u32 as HResult;
const WR_E_DUPLICATEATTRIBUTE: HResult = 0xc00c_ef04u32 as HResult;
const WR_E_NAMESPACEUNDECLARED: HResult = 0xc00c_ef09u32 as HResult;
const WR_E_INVALIDXMLSPACE: HResult = 0xc00c_ef0au32 as HResult;
const WR_E_INVALIDACTION: HResult = 0xc00c_ef0bu32 as HResult;
const WC_E_XMLCHARACTER: HResult = 0xc00c_ee2bu32 as HResult;
const WC_E_NAMECHARACTER: HResult = 0xc00c_ee2cu32 as HResult;

/// `IXmlWriter` (xmllite.idl, uuid 7279FC88-709D-4095-B63D-69FE4B0D9030).
const IID_IXML_WRITER: Guid = [
    0x88, 0xfc, 0x79, 0x72, 0x9d, 0x70, 0x95, 0x40, 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30,
];
/// `IXmlWriterOutput` (uuid C1131708-0F59-477F-9359-7D332451BC1A). It
/// is in no public header, and the writer is what names it: `SetOutput`
/// asks for this IID first and takes a stream's refusal for an answer.
/// An output answers it, and what it hands back is no IUnknown -- see
/// [`output_object`].
const IID_IXML_WRITER_OUTPUT: Guid = [
    0x08, 0x17, 0x13, 0xc1, 0x59, 0x0f, 0x7f, 0x47, 0x93, 0x59, 0x7d, 0x33, 0x24, 0x51, 0xbc, 0x1a,
];
/// `IMarshal` (00000003-0000-0000-C000-000000000046), which it refuses.
const IID_IMARSHAL: Guid = [3, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];

// IXmlWriter's vtable, in the order of xmllite.idl (gala's writer lists
// every slot, and this program calls the ones that take no reader).
const SET_OUTPUT: usize = 3;
const GET_PROPERTY: usize = 4;
const SET_PROPERTY: usize = 5;
const WRITE_ATTRIBUTES: usize = 6;
const WRITE_ATTRIBUTE_STRING: usize = 7;
const WRITE_CDATA: usize = 8;
const WRITE_CHAR_ENTITY: usize = 9;
const WRITE_CHARS: usize = 10;
const WRITE_COMMENT: usize = 11;
const WRITE_DOC_TYPE: usize = 12;
const WRITE_ELEMENT_STRING: usize = 13;
const WRITE_END_DOCUMENT: usize = 14;
const WRITE_END_ELEMENT: usize = 15;
const WRITE_ENTITY_REF: usize = 16;
const WRITE_FULL_END_ELEMENT: usize = 17;
const WRITE_NAME: usize = 18;
const WRITE_NMTOKEN: usize = 19;
const WRITE_NODE: usize = 20;
const WRITE_NODE_SHALLOW: usize = 21;
const WRITE_PI: usize = 22;
const WRITE_QUALIFIED_NAME: usize = 23;
const WRITE_RAW: usize = 24;
const WRITE_RAW_CHARS: usize = 25;
const WRITE_START_DOCUMENT: usize = 26;
const WRITE_START_ELEMENT: usize = 27;
const WRITE_STRING: usize = 28;
const WRITE_SURROGATE_CHAR_ENTITY: usize = 29;
const WRITE_WHITESPACE: usize = 30;
const FLUSH: usize = 31;

// XmlWriterProperty.
const PROP_MULTI_LANGUAGE: u32 = 0;
const PROP_INDENT: u32 = 1;
const PROP_BYTE_ORDER_MARK: u32 = 2;
const PROP_OMIT_XML_DECLARATION: u32 = 3;
const PROP_CONFORMANCE_LEVEL: u32 = 4;
/// Neither of these is a documented property: the first reads 0 and the
/// second is refused, which is where the enumeration ends.
const PROP_UNDOCUMENTED: u32 = 5;
const PROP_PAST_THE_END: u32 = 6;

// XmlStandalone.
const STANDALONE_OMIT: u32 = 0;
const STANDALONE_YES: u32 = 1;
const STANDALONE_NO: u32 = 2;

// XmlConformanceLevel.
const LEVEL_FRAGMENT: isize = 1;
const LEVEL_DOCUMENT: isize = 2;

// ---------------------------------------------------------------------
// The output: our own stream, which keeps what it is given.
// ---------------------------------------------------------------------

/// Enough for every case here, the long string included.
const CAP: usize = 8 * 1024;

/// The slots a writer must never call, so that a program may hand it a
/// stream that can only write: Seek, SetSize, CopyTo, Revert,
/// LockRegion, UnlockRegion, Stat and Clone.
const NEVER: u32 =
    (1 << 5) | (1 << 6) | (1 << 7) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13);

/// A stream that records the bytes written to it and which of its
/// methods were called.
#[repr(C)]
struct Out {
    vtable: *const StreamVtable,
    buf: [u8; CAP],
    /// Every byte written, even past what `buf` keeps.
    len: usize,
    writes: u32,
    commits: u32,
    refs: i32,
    used: u32,
    /// The first IID the writer asked for that is neither IUnknown nor a
    /// stream, which is [`IID_IXML_WRITER_OUTPUT`]: `SetOutput` asks a
    /// raw stream whether it is an output before it asks whether it is a
    /// stream, and this one refuses.
    unknown: Guid,
    /// Which stream interface this one admits to, so a writer given only
    /// one of the two is a case of its own.
    allow_stream: bool,
    allow_sequential: bool,
}

/// `this` as our stream.
///
/// # Safety
/// `this` is a pointer to a live [`Out`] (we handed it to the writer).
unsafe fn mark(this: Obj, slot: u32) -> &'static mut Out {
    // SAFETY: the caller guarantees a live Out, and the program is
    // single-threaded.
    let s = unsafe { &mut *(this as *mut Out) };
    s.used |= 1 << slot;
    s
}

extern "system" fn ow_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    // SAFETY: the writer calls this on the object we handed it.
    let s = unsafe { mark(this, 0) };
    // SAFETY: an IID from the caller.
    let iid = unsafe { &*iid };
    let sequential = *iid == IID_ISEQUENTIAL_STREAM;
    let stream = *iid == IID_ISTREAM;
    if sequential {
        s.used |= used::SEQUENTIAL_IID;
    }
    if stream {
        s.used |= used::STREAM_IID;
    }
    let known =
        *iid == IID_IUNKNOWN || (sequential && s.allow_sequential) || (stream && s.allow_stream);
    if !known {
        if !sequential && !stream && s.used & used::UNKNOWN_IID == 0 {
            s.unknown = *iid;
            s.used |= used::UNKNOWN_IID;
        }
        // SAFETY: an out pointer from the caller.
        unsafe { *out = null_mut() };
        return E_NOINTERFACE;
    }
    s.refs += 1;
    // SAFETY: as above.
    unsafe { *out = this };
    S_OK
}

extern "system" fn ow_add_ref(this: Obj) -> u32 {
    // SAFETY: see `ow_query`.
    let s = unsafe { mark(this, 1) };
    s.refs += 1;
    s.refs as u32
}

extern "system" fn ow_release(this: Obj) -> u32 {
    // SAFETY: see `ow_query`. The object is on the case's stack and
    // outlives the writer, so the last release frees nothing.
    let s = unsafe { mark(this, 2) };
    s.refs -= 1;
    s.refs as u32
}

extern "system" fn ow_write(this: Obj, buf: *const u8, len: u32, wrote: *mut u32) -> HResult {
    // SAFETY: see `ow_query`.
    let s = unsafe { mark(this, 4) };
    s.writes += 1;
    for i in 0..len as usize {
        if s.len + i < CAP {
            // SAFETY: a buffer of at least `len` bytes from the caller.
            s.buf[s.len + i] = unsafe { *buf.add(i) };
        }
    }
    s.len += len as usize;
    if !wrote.is_null() {
        // SAFETY: an out pointer from the caller.
        unsafe { *wrote = len };
    }
    S_OK
}

extern "system" fn ow_commit(this: Obj, _: u32) -> HResult {
    // SAFETY: see `ow_query`.
    let s = unsafe { mark(this, 8) };
    s.commits += 1;
    S_OK
}

/// Every other method: E_NOTIMPL, so what the writer needs of a stream
/// is what the run shows it used.
macro_rules! notimpl {
    ($name:ident, $slot:expr, fn($($t:ty),*)) => {
        extern "system" fn $name(this: Obj $(, _: $t)*) -> HResult {
            // SAFETY: see `ow_query`.
            unsafe { mark(this, $slot) };
            E_NOTIMPL
        }
    };
}

notimpl!(ow_read, 3, fn(*mut u8, u32, *mut u32));
notimpl!(ow_seek, 5, fn(i64, u32, *mut u64));
notimpl!(ow_set_size, 6, fn(u64));
notimpl!(ow_copy_to, 7, fn(Obj, u64, *mut u64, *mut u64));
notimpl!(ow_revert, 9, fn());
notimpl!(ow_lock, 10, fn(u64, u64, u32));
notimpl!(ow_unlock, 11, fn(u64, u64, u32));
notimpl!(ow_stat, 12, fn(*mut u8, u32));
notimpl!(ow_clone, 13, fn(*mut Obj));

static OUT_VTABLE: StreamVtable = StreamVtable {
    query: ow_query,
    add_ref: ow_add_ref,
    release: ow_release,
    read: ow_read,
    write: ow_write,
    seek: ow_seek,
    set_size: ow_set_size,
    copy_to: ow_copy_to,
    commit: ow_commit,
    revert: ow_revert,
    lock: ow_lock,
    unlock: ow_unlock,
    stat: ow_stat,
    clone: ow_clone,
};

impl Out {
    fn new() -> Self {
        Self {
            vtable: &OUT_VTABLE,
            buf: [0; CAP],
            len: 0,
            writes: 0,
            commits: 0,
            refs: 1,
            used: 0,
            unknown: [0; 16],
            allow_stream: true,
            allow_sequential: true,
        }
    }

    fn obj(&mut self) -> Obj {
        self as *mut Out as Obj
    }

    /// What it kept, which is everything up to [`CAP`].
    fn bytes(&self) -> &[u8] {
        let n = if self.len < CAP { self.len } else { CAP };
        &self.buf[..n]
    }
}

/// An object that is no stream at all: `SetOutput` must refuse it and
/// keep no reference to it.
#[repr(C)]
struct Plain {
    vtable: *const PlainVtable,
    refs: i32,
}

#[repr(C)]
struct PlainVtable {
    query: extern "system" fn(Obj, *const Guid, *mut Obj) -> HResult,
    add_ref: extern "system" fn(Obj) -> u32,
    release: extern "system" fn(Obj) -> u32,
}

extern "system" fn pl_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    // SAFETY: an IID and an out pointer from the caller.
    unsafe {
        if *iid != IID_IUNKNOWN {
            *out = null_mut();
            return E_NOINTERFACE;
        }
        let p = &mut *(this as *mut Plain);
        p.refs += 1;
        *out = this;
    }
    S_OK
}

extern "system" fn pl_add_ref(this: Obj) -> u32 {
    // SAFETY: a live Plain.
    let p = unsafe { &mut *(this as *mut Plain) };
    p.refs += 1;
    p.refs as u32
}

extern "system" fn pl_release(this: Obj) -> u32 {
    // SAFETY: a live Plain, which outlives every reference to it.
    let p = unsafe { &mut *(this as *mut Plain) };
    p.refs -= 1;
    p.refs as u32
}

static PLAIN_VTABLE: PlainVtable =
    PlainVtable { query: pl_query, add_ref: pl_add_ref, release: pl_release };

// ---------------------------------------------------------------------
// The writer's methods.
// ---------------------------------------------------------------------

/// A string argument that may be null, which most of the writer's
/// methods take and answer E_INVALIDARG or S_OK for.
struct Arg(Wide, bool);

impl Arg {
    fn new(v: Option<&str>) -> Self {
        match v {
            Some(t) => Arg(Wide::new(t), true),
            None => Arg(Wide::new(""), false),
        }
    }

    fn ptr(&self) -> *const u16 {
        if self.1 { self.0.ptr() } else { core::ptr::null() }
    }
}

/// One of the writer's methods that takes nothing but strings, of
/// which there is one with one, one with two, two with three and two
/// with four (a repetition cannot spell out the types, which hold no
/// name of their own to repeat on).
macro_rules! writes {
    ($name:ident, $slot:expr, $a:ident) => {
        fn $name(w: Obj, $a: Option<&str>) -> HResult {
            let $a = Arg::new($a);
            call!(w, $slot, fn(*const u16) -> HResult, $a.ptr())
        }
    };
    ($name:ident, $slot:expr, $a:ident, $b:ident) => {
        fn $name(w: Obj, $a: Option<&str>, $b: Option<&str>) -> HResult {
            let ($a, $b) = (Arg::new($a), Arg::new($b));
            call!(w, $slot, fn(*const u16, *const u16) -> HResult, $a.ptr(), $b.ptr())
        }
    };
    ($name:ident, $slot:expr, $a:ident, $b:ident, $c:ident) => {
        fn $name(w: Obj, $a: Option<&str>, $b: Option<&str>, $c: Option<&str>) -> HResult {
            let ($a, $b, $c) = (Arg::new($a), Arg::new($b), Arg::new($c));
            call!(
                w,
                $slot,
                fn(*const u16, *const u16, *const u16) -> HResult,
                $a.ptr(),
                $b.ptr(),
                $c.ptr()
            )
        }
    };
    ($name:ident, $slot:expr, $a:ident, $b:ident, $c:ident, $d:ident) => {
        fn $name(
            w: Obj,
            $a: Option<&str>,
            $b: Option<&str>,
            $c: Option<&str>,
            $d: Option<&str>,
        ) -> HResult {
            let ($a, $b, $c, $d) = (Arg::new($a), Arg::new($b), Arg::new($c), Arg::new($d));
            call!(
                w,
                $slot,
                fn(*const u16, *const u16, *const u16, *const u16) -> HResult,
                $a.ptr(),
                $b.ptr(),
                $c.ptr(),
                $d.ptr()
            )
        }
    };
}

writes!(start_element, WRITE_START_ELEMENT, prefix, local, ns);
writes!(attr, WRITE_ATTRIBUTE_STRING, prefix, local, ns, value);
writes!(element_string, WRITE_ELEMENT_STRING, prefix, local, ns, value);
writes!(string, WRITE_STRING, value);
writes!(raw, WRITE_RAW, value);
writes!(comment, WRITE_COMMENT, value);
writes!(cdata, WRITE_CDATA, value);
writes!(pi, WRITE_PI, name, value);
writes!(whitespace, WRITE_WHITESPACE, value);
writes!(entity_ref, WRITE_ENTITY_REF, value);
writes!(name, WRITE_NAME, value);
writes!(nmtoken, WRITE_NMTOKEN, value);
writes!(qualified_name, WRITE_QUALIFIED_NAME, local, ns);
writes!(doc_type, WRITE_DOC_TYPE, name, public, system, subset);

fn start_document(w: Obj, standalone: u32) -> HResult {
    call!(w, WRITE_START_DOCUMENT, fn(u32) -> HResult, standalone)
}

fn end_element(w: Obj) -> HResult {
    call!(w, WRITE_END_ELEMENT, fn() -> HResult,)
}

fn full_end_element(w: Obj) -> HResult {
    call!(w, WRITE_FULL_END_ELEMENT, fn() -> HResult,)
}

fn end_document(w: Obj) -> HResult {
    call!(w, WRITE_END_DOCUMENT, fn() -> HResult,)
}

fn flush(w: Obj) -> HResult {
    call!(w, FLUSH, fn() -> HResult,)
}

fn char_entity(w: Obj, ch: u16) -> HResult {
    call!(w, WRITE_CHAR_ENTITY, fn(u16) -> HResult, ch)
}

fn surrogate(w: Obj, low: u16, high: u16) -> HResult {
    call!(w, WRITE_SURROGATE_CHAR_ENTITY, fn(u16, u16) -> HResult, low, high)
}

fn chars(w: Obj, s: &str) -> HResult {
    let a = Wide::new(s);
    call!(w, WRITE_CHARS, fn(*const u16, u32) -> HResult, a.ptr(), s.encode_utf16().count() as u32)
}

fn raw_chars(w: Obj, s: &str) -> HResult {
    let a = Wide::new(s);
    let n = s.encode_utf16().count() as u32;
    call!(w, WRITE_RAW_CHARS, fn(*const u16, u32) -> HResult, a.ptr(), n)
}

fn set_output(w: Obj, out: Obj) -> HResult {
    call!(w, SET_OUTPUT, fn(Obj) -> HResult, out)
}

fn set_prop(w: Obj, which: u32, value: isize) -> HResult {
    call!(w, SET_PROPERTY, fn(u32, isize) -> HResult, which, value)
}

/// A property and the value it answered, which is left at the sentinel
/// when the writer refuses the call.
fn get_prop(w: Obj, which: u32) -> (HResult, isize) {
    let mut v: isize = 0x7ead_bee5;
    let hr = call!(w, GET_PROPERTY, fn(u32, *mut isize) -> HResult, which, &mut v);
    (hr, v)
}

fn release(w: Obj) -> u32 {
    call!(w, RELEASE, fn() -> u32,)
}

// ---------------------------------------------------------------------
// The cases.
// ---------------------------------------------------------------------

/// The MultiLanguage property is an object, and the writer holds
/// references to it: one from the moment it is set, a second one once it
/// starts writing, and it gives both back when it is released -- so a
/// program may let go of its own reference as soon as it has set the
/// property. It is never asked for an interface (the reader does the
/// same, props::objects).
fn multi_language(c: &mut Checks) -> Result<(), u32> {
    let mut spy = Spy::new();
    let mut out = Out::new();
    let w = writer(c)?;
    c.hr(set_prop(w, PROP_MULTI_LANGUAGE, spy.obj() as isize), S_OK)?;
    c.eq(spy.refs as u64, 2)?;
    c.eq(u64::from(spy.queried), 0)?;
    // An output of its own is nothing to the property.
    c.hr(set_output(w, out.obj()), S_OK)?;
    c.eq(spy.refs as u64, 2)?;
    // Writing takes the second reference.
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.eq(spy.refs as u64, 3)?;
    // And once writing has begun the property is locked like the rest,
    // with no reference given back.
    c.hr(set_prop(w, PROP_MULTI_LANGUAGE, 0), E_ACCESSDENIED)?;
    c.eq(spy.refs as u64, 3)?;
    // Releasing the writer gives both back.
    c.eq(u64::from(release(w)), 0)?;
    c.eq(spy.refs as u64, 1)?;
    c.eq(u64::from(spy.queried), 0)
}

/// A writer with no output yet.
fn writer(c: &mut Checks) -> Result<Obj, u32> {
    let mut w: Obj = null_mut();
    // SAFETY: a plain call; the IID and the out pointer are ours.
    c.hr(unsafe { CreateXmlWriter(&IID_IXML_WRITER, &mut w, null_mut()) }, S_OK)?;
    c.ok(!w.is_null(), 0)?;
    Ok(w)
}

/// A writer whose properties are set and whose output is `out`. The
/// order is the one a program has to use: writing locks the properties,
/// so they go in before the first call that produces bytes.
fn writing(c: &mut Checks, props: &[(u32, isize)], out: &mut Out) -> Result<Obj, u32> {
    let obj = out.obj();
    writing_obj(c, props, obj)
}

/// The same, where the output is an `IXmlWriterOutput` and not the
/// stream itself.
fn writing_obj(c: &mut Checks, props: &[(u32, isize)], out: Obj) -> Result<Obj, u32> {
    let w = writer(c)?;
    for &(which, value) in props {
        c.hr(set_prop(w, which, value), S_OK)?;
    }
    c.hr(set_output(w, out), S_OK)?;
    Ok(w)
}

/// What a case left on its stream, as a `doc` line -- printed whether or
/// not it is what Windows wrote, since a writer that differs is read
/// here and not guessed at -- and then checked byte for byte.
#[track_caller]
fn doc(c: &mut Checks, what: &str, out: &Out, want: &[u8]) -> Result<(), u32> {
    Line::new()
        .s(NAME.as_bytes())
        .s(b": doc ")
        .s(what.as_bytes())
        .s(b" ")
        .dec(out.len as u64)
        .s(b" bytes \"")
        .esc(out.bytes())
        .s(b"\"\r\n")
        .print();
    c.eq(out.len as u64, want.len() as u64)?;
    c.ok(out.bytes() == want, out.len as u64)
}

/// The object, its properties, and what it answers with no output.
fn object(c: &mut Checks) -> Result<(), u32> {
    // A writer is asked for by IID, and the reader's is not it.
    let mut p: Obj = usize::MAX as Obj;
    // SAFETY: a plain call; the IID and the out pointer are ours.
    c.hr(unsafe { CreateXmlWriter(&IID_IXML_READER, &mut p, null_mut()) }, E_NOINTERFACE)?;
    c.ok(p.is_null(), 1)?;
    // SAFETY: as above, with nowhere to put the answer.
    c.hr(unsafe { CreateXmlWriter(&IID_IXML_WRITER, null_mut(), null_mut()) }, E_INVALIDARG)?;

    let w = writer(c)?;
    // It is an IUnknown and an IXmlWriter and nothing else.
    for (iid, want) in [
        (&IID_IUNKNOWN, S_OK),
        (&IID_IXML_WRITER, S_OK),
        (&IID_IXML_READER, E_NOINTERFACE),
        (&IID_IMARSHAL, E_NOINTERFACE),
    ] {
        let mut q: Obj = usize::MAX as Obj;
        c.hr(call!(w, 0, fn(*const Guid, *mut Obj) -> HResult, iid, &mut q), want)?;
        if want == S_OK {
            c.ok(!q.is_null(), 2)?;
            release(q);
        } else {
            c.ok(q.is_null(), 3)?;
        }
    }

    // The defaults. ByteOrderMark is TRUE, and a writer given a stream
    // never writes one whatever it says: the mark belongs to an output
    // made with a wide encoding ([`output_marks`]).
    for (which, want) in [
        (PROP_MULTI_LANGUAGE, 0),
        (PROP_INDENT, 0),
        (PROP_BYTE_ORDER_MARK, 1),
        (PROP_OMIT_XML_DECLARATION, 0),
        (PROP_CONFORMANCE_LEVEL, LEVEL_DOCUMENT),
        (PROP_UNDOCUMENTED, 0),
    ] {
        let (hr, v) = get_prop(w, which);
        c.hr(hr, S_OK)?;
        c.eq(v as u64, want as u64)?;
    }
    // Past the end of the enumeration: refused both ways, and the out
    // value is left as it was.
    let (hr, v) = get_prop(w, PROP_PAST_THE_END);
    c.hr(hr, E_NOTIMPL)?;
    c.eq(v as u64, 0x7ead_bee5)?;
    c.hr(set_prop(w, PROP_PAST_THE_END, 1), E_NOTIMPL)?;
    // Nowhere to put the answer.
    c.hr(
        call!(w, GET_PROPERTY, fn(u32, *mut isize) -> HResult, PROP_INDENT, null_mut::<isize>()),
        E_INVALIDARG,
    )?;
    // Every documented property is taken, and a level is read back.
    for (which, value) in [
        (PROP_INDENT, 1),
        (PROP_BYTE_ORDER_MARK, 0),
        (PROP_OMIT_XML_DECLARATION, 1),
        (PROP_CONFORMANCE_LEVEL, LEVEL_FRAGMENT),
    ] {
        c.hr(set_prop(w, which, value), S_OK)?;
        let (hr, v) = get_prop(w, which);
        c.hr(hr, S_OK)?;
        c.eq(v as u64, value as u64)?;
    }
    // A level outside the enumeration is refused, and the old one stays.
    c.hr(set_prop(w, PROP_CONFORMANCE_LEVEL, 3), E_INVALIDARG)?;
    let (hr, v) = get_prop(w, PROP_CONFORMANCE_LEVEL);
    c.hr(hr, S_OK)?;
    c.eq(v as u64, LEVEL_FRAGMENT as u64)?;

    // With no output, a write is E_UNEXPECTED and Flush is S_OK --
    // except where the call is also out of place, which is answered
    // first: the level set just above is Fragment, which has no
    // document to start, and that is the code even with nowhere to
    // write it.
    c.hr(start_document(w, STANDALONE_OMIT), WR_E_INVALIDACTION)?;
    c.hr(start_element(w, None, Some("a"), None), E_UNEXPECTED)?;
    c.hr(string(w, Some("text")), E_UNEXPECTED)?;
    c.hr(flush(w), S_OK)?;
    // And SetOutput(NULL) is S_OK and leaves it that way.
    c.hr(set_output(w, null_mut()), S_OK)?;
    c.hr(start_element(w, None, Some("a"), None), E_UNEXPECTED)?;
    c.hr(end_document(w), E_UNEXPECTED)?;
    c.hr(flush(w), S_OK)?;

    // An object that is no stream is refused, and no reference is kept.
    let mut plain = Plain { vtable: &PLAIN_VTABLE, refs: 1 };
    c.hr(set_output(w, &mut plain as *mut Plain as Obj), E_NOINTERFACE)?;
    c.eq(plain.refs as u64, 1)?;

    // A property is still free right after the output is set: it is
    // writing that locks them, so a program may set them up to the
    // first call that produces bytes and not after.
    let mut out = Out::new();
    c.hr(set_output(w, out.obj()), S_OK)?;
    c.hr(set_prop(w, PROP_INDENT, 1), S_OK)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(set_prop(w, PROP_INDENT, 0), E_ACCESSDENIED)?;
    c.hr(set_prop(w, PROP_CONFORMANCE_LEVEL, LEVEL_DOCUMENT), E_ACCESSDENIED)?;
    // And a property is read back whether or not it may still be set.
    let (hr, v) = get_prop(w, PROP_INDENT);
    c.hr(hr, S_OK)?;
    c.eq(v as u64, 1)?;
    c.eq(u64::from(release(w)), 0)?;
    Ok(())
}

/// A document with the properties left alone: the declaration, an
/// attribute, a prefixed element, an empty element, a comment, a
/// processing instruction, CDATA and a full end element. And what the
/// writer asked of the stream, which is the `out` line.
fn document(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[], &mut out)?;
    c.hr(start_document(w, STANDALONE_OMIT), S_OK)?;
    c.hr(start_element(w, None, Some("root"), None), S_OK)?;
    c.hr(attr(w, None, Some("id"), None, Some("7")), S_OK)?;
    c.hr(start_element(w, Some("p"), Some("child"), Some("urn:p")), S_OK)?;
    c.hr(string(w, Some("hello")), S_OK)?;
    c.hr(end_element(w), S_OK)?;
    c.hr(element_string(w, None, Some("e"), None, None), S_OK)?;
    c.hr(element_string(w, None, Some("f"), None, Some("body")), S_OK)?;
    c.hr(comment(w, Some("a note")), S_OK)?;
    c.hr(pi(w, Some("pi"), Some("go")), S_OK)?;
    c.hr(cdata(w, Some("raw < text")), S_OK)?;
    c.hr(full_end_element(w), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    doc(
        c,
        "document",
        &out,
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><root id=\"7\"><p:child xmlns:p=\"urn:p\">hello</p:child><e /><f>body</f><!--a note--><?pi go?><![CDATA[raw < text]]></root>",
    )?;

    Line::new()
        .s(NAME.as_bytes())
        .s(b": out used=")
        .hex(u64::from(out.used))
        .s(b" writes=")
        .dec(u64::from(out.writes))
        .s(b" commits=")
        .dec(u64::from(out.commits))
        .s(b" refs=")
        .dec(out.refs as u64)
        .s(b" unknown=")
        .guid(&out.unknown)
        .s(b"\r\n")
        .print();
    // What the writer asks of a stream: QueryInterface, AddRef, Write
    // and Commit, and nothing else -- never Seek, SetSize, Stat or
    // Clone, so a stream that can only write is enough. The IID
    // SetOutput asks for first is one of its own and may be refused.
    c.eq(u64::from(out.used & NEVER), 0)?;
    c.ok(out.used & used::STREAM_IID != 0, u64::from(out.used))?;
    c.ok(out.commits > 0, u64::from(out.commits))?;
    c.ok(out.writes > 0, u64::from(out.writes))?;
    // The reference SetOutput took is given back with the writer.
    c.eq(u64::from(release(w)), 0)?;
    c.eq(out.refs as u64, 1)
}

/// Indenting: CRLF and two spaces a level, and no line end at the end.
fn indent(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[(PROP_INDENT, 1)], &mut out)?;
    c.hr(start_document(w, STANDALONE_OMIT), S_OK)?;
    c.hr(start_element(w, None, Some("root"), None), S_OK)?;
    c.hr(start_element(w, None, Some("child"), None), S_OK)?;
    c.hr(string(w, Some("hello")), S_OK)?;
    c.hr(end_element(w), S_OK)?;
    c.hr(start_element(w, None, Some("empty"), None), S_OK)?;
    c.hr(end_element(w), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(
        c,
        "indent",
        &out,
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<root>\r\n  <child>hello</child>\r\n  <empty />\r\n</root>",
    )
}

/// What an attribute value escapes and what text escapes, which are not
/// the same, and every way a character can be written raw or by
/// reference. A line end in text becomes CRLF; in an attribute value it
/// becomes a reference.
fn escapes(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    let awkward = "<&>\"'\ttab\nnl\rcr";
    c.hr(start_element(w, None, Some("a"), None), S_OK)?;
    c.hr(attr(w, None, Some("v"), None, Some(awkward)), S_OK)?;
    c.hr(string(w, Some(awkward)), S_OK)?;
    c.hr(raw(w, Some("<raw/>")), S_OK)?;
    c.hr(char_entity(w, 0x41), S_OK)?;
    c.hr(entity_ref(w, Some("amp")), S_OK)?;
    c.hr(whitespace(w, Some("  ")), S_OK)?;
    c.hr(surrogate(w, 0xdc00, 0xd800), S_OK)?;
    c.hr(chars(w, "chars"), S_OK)?;
    c.hr(raw_chars(w, "<rawchars/>"), S_OK)?;
    c.hr(name(w, Some("nm")), S_OK)?;
    c.hr(nmtoken(w, Some("tok")), S_OK)?;
    c.hr(qualified_name(w, Some("q"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(
        c,
        "escapes",
        &out,
        b"<a v=\"&lt;&amp;>&quot;'&#x9;tab&#xA;nl&#xD;cr\">&lt;&amp;&gt;\"'\ttab\r\nnl\r\ncr<raw/>&#x41;&amp;  &#x10000;chars<rawchars/>nmtokq</a>",
    )
}

/// The XML declaration: what it says, which call writes it, and what
/// that call settles. A standalone declaration first, with ByteOrderMark
/// asked for, since a stream output never gets one -- and then the place
/// of the declaration, which is WriteStartDocument's call and no other's:
/// it goes out before the conformance level is looked at, and the call
/// locks the properties whether or not a byte comes of it.
fn declaration(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[(PROP_BYTE_ORDER_MARK, 1)], &mut out)?;
    c.hr(start_document(w, STANDALONE_YES), S_OK)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(
        c,
        "declaration",
        &out,
        b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><r />",
    )?;

    // It is WriteStartDocument that writes the declaration and no other
    // call: an element, a comment or a doctype written without a
    // document started gets none, however much is written after it.
    // WriteEndDocument is not that call either -- it ends what an
    // element opened, which is why it answers a comment on its own with
    // the refusal and the element with S_OK, document or no document.
    for (label, write) in [
        ("element-no-declaration", 0u32),
        ("comment-no-declaration", 1),
        ("doctype-no-declaration", 2),
    ] {
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        let want: &[u8] = match write {
            0 => {
                c.hr(start_element(w, None, Some("q"), None), S_OK)?;
                c.hr(end_document(w), S_OK)?;
                b"<q />"
            }
            1 => {
                c.hr(comment(w, Some("c")), S_OK)?;
                c.hr(end_document(w), WR_E_INVALIDACTION)?;
                b"<!--c-->"
            }
            _ => {
                c.hr(doc_type(w, Some("q"), None, None, None), S_OK)?;
                c.hr(start_element(w, None, Some("q"), None), S_OK)?;
                c.hr(end_document(w), S_OK)?;
                b"<!DOCTYPE q><q />"
            }
        };
        c.hr(flush(w), S_OK)?;
        c.eq(u64::from(release(w)), 0)?;
        doc(c, label, &out, want)?;
    }

    // An ended document is ended: a second WriteEndDocument and any
    // element after it are both out of place, and neither kills the
    // writer. An element closed by hand leaves the document ready to be
    // ended all the same.
    let mut out = Out::new();
    let w = writing(c, &[], &mut out)?;
    c.hr(start_element(w, None, Some("q"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(end_document(w), WR_E_INVALIDACTION)?;
    c.hr(start_element(w, None, Some("z"), None), WR_E_INVALIDACTION)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "document-ended-once", &out, b"<q />")?;

    let mut out = Out::new();
    let w = writing(c, &[], &mut out)?;
    c.hr(start_element(w, None, Some("q"), None), S_OK)?;
    c.hr(end_element(w), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "end-element-then-document", &out, b"<q />")?;

    // And a doctype is not the document being started: the start
    // document after it is out of place, and the writer is dead.
    let mut out = Out::new();
    let w = writing(c, &[], &mut out)?;
    c.hr(doc_type(w, Some("q"), None, None, None), S_OK)?;
    c.hr(start_document(w, STANDALONE_OMIT), WR_E_INVALIDACTION)?;
    c.hr(start_element(w, None, Some("q"), None), WR_E_INVALIDACTION)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "doctype-then-start", &out, b"<!DOCTYPE q>")?;

    // The declaration reaches the stream at the call that asks for it,
    // with nothing else written -- and that call is what locks the
    // properties, whether or not a byte came of it.
    let mut out = Out::new();
    let w = writing(c, &[], &mut out)?;
    c.hr(start_document(w, STANDALONE_OMIT), S_OK)?;
    c.hr(set_prop(w, PROP_INDENT, 1), E_ACCESSDENIED)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "declaration-alone", &out, b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>")?;

    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_document(w, STANDALONE_OMIT), S_OK)?;
    c.hr(set_prop(w, PROP_INDENT, 1), E_ACCESSDENIED)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "omitted-declaration-locks", &out, b"")?;

    // A fragment has no document to start -- and the declaration is
    // written before the level is looked at, so the stream gets it all
    // the same, standalone and all, and the refusal is the answer. The
    // writer lives through it: in a fragment the call was never going
    // to be answered, and a second one is refused the same way.
    let mut out = Out::new();
    let w = writing(c, &[(PROP_CONFORMANCE_LEVEL, LEVEL_FRAGMENT)], &mut out)?;
    c.hr(start_document(w, STANDALONE_YES), WR_E_INVALIDACTION)?;
    c.hr(start_document(w, STANDALONE_YES), WR_E_INVALIDACTION)?;
    c.hr(set_prop(w, PROP_INDENT, 1), E_ACCESSDENIED)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(end_element(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(
        c,
        "fragment-start-document",
        &out,
        b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><r />",
    )?;

    // With the declaration left out there is nothing to write, so
    // nothing is written and nothing is locked.
    let mut out = Out::new();
    let w = writing(
        c,
        &[(PROP_OMIT_XML_DECLARATION, 1), (PROP_CONFORMANCE_LEVEL, LEVEL_FRAGMENT)],
        &mut out,
    )?;
    c.hr(start_document(w, STANDALONE_OMIT), WR_E_INVALIDACTION)?;
    c.hr(set_prop(w, PROP_INDENT, 1), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "fragment-omitted", &out, b"")?;

    // Anything written before the start document is out of place: in a
    // document that kills the writer, in a fragment it does not.
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(start_document(w, STANDALONE_OMIT), WR_E_INVALIDACTION)?;
    c.hr(end_element(w), WR_E_INVALIDACTION)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "element-then-start", &out, b"<r")?;

    let mut out = Out::new();
    let w = writing(
        c,
        &[(PROP_OMIT_XML_DECLARATION, 1), (PROP_CONFORMANCE_LEVEL, LEVEL_FRAGMENT)],
        &mut out,
    )?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(start_document(w, STANDALONE_OMIT), WR_E_INVALIDACTION)?;
    c.hr(end_element(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "fragment-element-then-start", &out, b"<r />")?;

    // And a declaration with nowhere to go is what a writer with no
    // output answers about: E_UNEXPECTED where it is to be written, and
    // the level's refusal where it is not. Neither settles anything --
    // the properties are open and the call can be asked again.
    let w = writer(c)?;
    c.hr(set_prop(w, PROP_CONFORMANCE_LEVEL, LEVEL_FRAGMENT), S_OK)?;
    c.hr(start_document(w, STANDALONE_OMIT), E_UNEXPECTED)?;
    c.hr(start_document(w, STANDALONE_OMIT), E_UNEXPECTED)?;
    c.hr(set_prop(w, PROP_INDENT, 1), S_OK)?;
    c.hr(set_prop(w, PROP_OMIT_XML_DECLARATION, 1), S_OK)?;
    c.hr(start_document(w, STANDALONE_OMIT), WR_E_INVALIDACTION)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;

    // A document with no output has nowhere to write either way.
    let w = writer(c)?;
    c.hr(set_prop(w, PROP_OMIT_XML_DECLARATION, 1), S_OK)?;
    c.hr(start_document(w, STANDALONE_OMIT), E_UNEXPECTED)?;
    c.hr(start_document(w, STANDALONE_OMIT), E_UNEXPECTED)?;
    c.hr(set_prop(w, PROP_INDENT, 1), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)
}

/// Names a writer refuses, and the arguments it takes as nothing at all.
fn names(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, None, None), E_INVALIDARG)?;
    c.hr(start_element(w, None, Some(""), None), E_INVALIDARG)?;
    c.hr(start_element(w, None, Some("1bad"), None), WC_E_NAMECHARACTER)?;
    c.hr(start_element(w, None, Some("a b"), None), WC_E_NAMECHARACTER)?;
    // A prefix with no namespace to go with it.
    c.hr(start_element(w, Some("p"), Some("ok"), None), WR_E_NSPREFIXWITHEMPTYNSURI)?;
    // A namespace with no prefix is the default one.
    c.hr(start_element(w, None, Some("ok"), Some("urn:x")), S_OK)?;
    // Nothing to write is not an error.
    c.hr(string(w, None), S_OK)?;
    c.hr(comment(w, None), S_OK)?;
    // A comment keeps what would end it apart instead of refusing it.
    c.hr(comment(w, Some("no -- allowed?")), S_OK)?;
    // The one reserved processing instruction name, which kills it.
    c.hr(pi(w, Some("xml"), Some("bad")), WR_E_INVALIDACTION)?;
    c.hr(cdata(w, Some("]]>")), WR_E_INVALIDACTION)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "names", &out, b"<ok xmlns=\"urn:x\"><!----><!--no - - allowed?-->")
}

/// Attributes and the namespaces they declare: a duplicate, the two
/// reserved prefixes, an undeclared prefix (which is dropped) and a
/// namespace with no prefix (which gets one invented, declared at the
/// end of the start tag).
fn attributes(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(attr(w, None, Some("a"), None, Some("1")), S_OK)?;
    c.hr(attr(w, None, Some("a"), None, Some("2")), WR_E_DUPLICATEATTRIBUTE)?;
    c.hr(attr(w, Some("xmlns"), Some("p"), None, Some("urn:p")), S_OK)?;
    c.hr(attr(w, Some("p"), Some("b"), None, Some("3")), S_OK)?;
    c.hr(attr(w, Some("q"), Some("c"), None, Some("4")), S_OK)?;
    c.hr(attr(w, None, Some("d"), Some("urn:d"), Some("5")), S_OK)?;
    c.hr(attr(w, None, Some("xmlns"), None, Some("urn:def")), WR_E_NSPREFIXDECLARED)?;
    c.hr(attr(w, Some("xml"), Some("space"), None, Some("preserve")), S_OK)?;
    c.hr(attr(w, Some("xml"), Some("space"), None, Some("nonsense")), WR_E_INVALIDXMLSPACE)?;
    c.hr(attr(w, None, Some("e"), None, None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(
        c,
        "attributes",
        &out,
        b"<r a=\"1\" xmlns:p=\"urn:p\" p:b=\"3\" c=\"4\" p2:d=\"5\" xml:space=\"preserve\" e=\"\" xmlns:p2=\"urn:d\" />",
    )
}

/// A qualified name wants its namespace declared, and the refusal does
/// not kill the writer.
fn qualified(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, Some("p"), Some("r"), Some("urn:p")), S_OK)?;
    c.hr(qualified_name(w, Some("name"), Some("urn:p")), S_OK)?;
    c.hr(qualified_name(w, Some("name"), Some("urn:nowhere")), WR_E_NAMESPACEUNDECLARED)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "qualified", &out, b"<p:r xmlns:p=\"urn:p\">p:name</p:r>")
}

/// The conformance level: a document has one root and no text outside
/// it, a fragment has as many as it likes and no declaration of its own
/// -- though the declaration is still written when it was not omitted.
fn levels(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("one"), None), S_OK)?;
    c.hr(end_element(w), S_OK)?;
    c.hr(start_element(w, None, Some("two"), None), WR_E_INVALIDACTION)?;
    c.hr(end_document(w), WR_E_INVALIDACTION)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "document-level", &out, b"<one />")?;

    let mut out = Out::new();
    let w = writing(
        c,
        &[(PROP_OMIT_XML_DECLARATION, 1), (PROP_CONFORMANCE_LEVEL, LEVEL_FRAGMENT)],
        &mut out,
    )?;
    c.hr(string(w, Some("top text")), S_OK)?;
    c.hr(start_element(w, None, Some("one"), None), S_OK)?;
    c.hr(end_element(w), S_OK)?;
    c.hr(start_element(w, None, Some("two"), None), S_OK)?;
    // A fragment has no document to start or end.
    c.hr(end_document(w), WR_E_INVALIDACTION)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "fragment-level", &out, b"top text<one /><two />")?;

    let mut out = Out::new();
    let w = writing(c, &[(PROP_CONFORMANCE_LEVEL, LEVEL_FRAGMENT)], &mut out)?;
    c.hr(start_document(w, STANDALONE_OMIT), WR_E_INVALIDACTION)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(end_document(w), WR_E_INVALIDACTION)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "fragment-declaration", &out, b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><r />")?;

    // White space at the top of a document is allowed where text is not,
    // and neither refusal kills the writer: the next call is answered
    // for what it is.
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(whitespace(w, Some("  \t")), S_OK)?;
    c.hr(string(w, Some("text at the top")), WR_E_INVALIDACTION)?;
    c.hr(whitespace(w, Some("x")), WR_E_NONWHITESPACE)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "top-level", &out, b"  \t")
}

/// A doctype, and a declaration and a doctype where they cannot go.
/// Flush writes a start tag it has not finished.
fn doctype(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[], &mut out)?;
    c.hr(start_document(w, STANDALONE_NO), S_OK)?;
    c.hr(doc_type(w, Some("r"), Some("urn:pub"), Some("r.dtd"), None), S_OK)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(start_document(w, STANDALONE_OMIT), WR_E_INVALIDACTION)?;
    c.hr(doc_type(w, Some("late"), None, None, None), WR_E_INVALIDACTION)?;
    c.hr(end_document(w), WR_E_INVALIDACTION)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(
        c,
        "doctype",
        &out,
        b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?><!DOCTYPE r PUBLIC \"urn:pub\" \"r.dtd\"><r",
    )
}

/// Characters and entities: a surrogate pair that is none, a character
/// that cannot be written at all, an entity nobody declared (which is
/// written anyway) and text past ASCII, which comes out as UTF-8.
fn entities(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(surrogate(w, 0x0041, 0x0042), WC_E_XMLCHARACTER)?;
    c.hr(char_entity(w, 0), WC_E_XMLCHARACTER)?;
    c.hr(char_entity(w, 0x0a), S_OK)?;
    c.hr(entity_ref(w, Some("unknown")), S_OK)?;
    c.hr(entity_ref(w, Some("1bad")), WC_E_NAMECHARACTER)?;
    c.hr(string(w, Some("\u{e9}\u{4e2d}")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "entities", &out, b"<r>&#xA;&unknown;\xc3\xa9\xe4\xb8\xad</r>")
}

/// Which refusals leave the writer dead. A bad argument does not: the
/// call is the one that is wrong. A call that cannot go where the
/// document now is does, and every call after it is refused the same way
/// while Flush still answers S_OK.
fn poison(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(end_element(w), E_INVALIDARG)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "after-bad-end", &out, b"<r />")?;

    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("1bad"), None), WC_E_NAMECHARACTER)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "after-bad-name", &out, b"<r />")?;

    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(attr(w, None, Some("a"), None, Some("1")), WR_E_INVALIDACTION)?;
    c.hr(start_element(w, None, Some("r"), None), WR_E_INVALIDACTION)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "after-stray-attribute", &out, b"")?;

    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(pi(w, Some("xml"), Some("x")), WR_E_INVALIDACTION)?;
    c.hr(comment(w, Some("after")), WR_E_INVALIDACTION)?;
    c.hr(end_document(w), WR_E_INVALIDACTION)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    // Flush writes what there is, which is a start tag with no end: a
    // dead writer keeps the document it had, unfinished.
    doc(c, "after-reserved-pi", &out, b"<r")
}

/// Either stream interface alone is enough, and a second SetOutput
/// starts the writer over.
fn outputs(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    out.allow_stream = false;
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("seq"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    doc(c, "sequential-only", &out, b"<seq />")?;
    c.ok(out.used & used::SEQUENTIAL_IID != 0, u64::from(out.used))?;

    let mut out = Out::new();
    out.allow_sequential = false;
    c.hr(set_output(w, out.obj()), S_OK)?;
    c.hr(start_element(w, None, Some("istr"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    doc(c, "stream-only", &out, b"<istr />")?;
    c.ok(out.used & used::STREAM_IID != 0, u64::from(out.used))?;

    // A writer that has finished a document writes another after a new
    // output, and the old stream's reference is given back.
    let mut again = Out::new();
    c.hr(set_output(w, again.obj()), S_OK)?;
    c.eq(out.refs as u64, 1)?;
    c.hr(start_element(w, None, Some("again"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    doc(c, "second-output", &again, b"<again />")?;
    c.eq(u64::from(release(w)), 0)
}

/// Nothing reaches the stream until it is asked for, and Release asks:
/// it closes what is open where Flush would not.
fn release_flushes(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(string(w, Some("x")), S_OK)?;
    c.eq(out.len as u64, 0)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "release", &out, b"<r>x</r>")
}

/// A string longer than anything the writer can hold at once. How it
/// breaks the bytes up is its own business (the `doc` line says), so
/// only what came out is checked.
fn long(c: &mut Checks) -> Result<(), u32> {
    const N: usize = 4000;
    let mut x = [0u16; N + 1];
    for slot in x.iter_mut().take(N) {
        *slot = u16::from(b'x');
    }
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(call!(w, WRITE_STRING, fn(*const u16) -> HResult, x.as_ptr()), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    Line::new()
        .s(NAME.as_bytes())
        .s(b": doc long ")
        .dec(out.len as u64)
        .s(b" bytes in ")
        .dec(u64::from(out.writes))
        .s(b" write(s)\r\n")
        .print();
    c.eq(out.len as u64, (N + 7) as u64)?;
    c.ok(&out.bytes()[..3] == b"<r>", 0)?;
    c.ok(&out.bytes()[N + 3..] == b"</r>", 1)?;
    c.ok(out.bytes()[3..N + 3].iter().all(|&b| b == b'x'), 2)
}

/// The places an implementation would otherwise have to guess: the
/// prefix a writer invents when nothing at all is declared, a comment
/// whose text ends in the character its own end begins with, a CDATA
/// section holding the one thing it cannot hold, an attribute that
/// comes after its element's content, and the two shapes of a doctype
/// the document above does not use.
fn more(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(attr(w, None, Some("a"), Some("urn:a"), Some("1")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "invented-prefix", &out, b"<r p1:a=\"1\" xmlns:p1=\"urn:a\" />")?;

    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(comment(w, Some("ends in -")), S_OK)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(cdata(w, Some("a ]]> inside")), S_OK)?;
    c.hr(string(w, Some("a\r\nb")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(
        c,
        "awkward-content",
        &out,
        b"<!--ends in - --><r><![CDATA[a ]]]]><![CDATA[> inside]]>a\r\nb</r>",
    )?;

    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(string(w, Some("x")), S_OK)?;
    c.hr(attr(w, None, Some("a"), None, Some("1")), WR_E_INVALIDACTION)?;
    c.hr(start_element(w, None, Some("late"), None), WR_E_INVALIDACTION)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "late-attribute", &out, b"<r>x")?;

    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(doc_type(w, Some("r"), None, Some("r.dtd"), None), S_OK)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "doctype-system", &out, b"<!DOCTYPE r SYSTEM \"r.dtd\"><r />")?;

    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(doc_type(w, Some("r"), None, None, Some("<!ENTITY x \"y\">")), S_OK)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    release(w);
    doc(c, "doctype-subset", &out, b"<!DOCTYPE r [<!ENTITY x \"y\">]><r />")
}

// ---------------------------------------------------------------------
// The output object: an encoding put in front of the stream.
// ---------------------------------------------------------------------

/// An output over `out`, named. Neither creator looks at the name: an
/// encoding XmlLite has never heard of is S_OK here and fails at every
/// write ([`output_unknown`]).
fn named(c: &mut Checks, out: &mut Out, enc: &str) -> Result<Obj, u32> {
    let mut o: Obj = null_mut();
    let w = Wide::new(enc);
    // SAFETY: a plain call; the stream and the out pointer are ours.
    let hr =
        unsafe { CreateXmlWriterOutputWithEncodingName(out.obj(), null_mut(), w.ptr(), &mut o) };
    c.hr(hr, S_OK)?;
    c.ok(!o.is_null(), 0)?;
    Ok(o)
}

/// The same, by code page.
fn by_page(c: &mut Checks, out: &mut Out, page: u32) -> Result<Obj, u32> {
    let mut o: Obj = null_mut();
    // SAFETY: as in `named`.
    let hr =
        unsafe { CreateXmlWriterOutputWithEncodingCodePage(out.obj(), null_mut(), page, &mut o) };
    c.hr(hr, S_OK)?;
    c.ok(!o.is_null(), 0)?;
    Ok(o)
}

/// Bytes a case expects, put together rather than spelled out: a
/// declaration is the same shape in every encoding, and only the name
/// in it and the width of a character differ.
struct Build {
    buf: [u8; 256],
    len: usize,
}

impl Build {
    fn new() -> Self {
        Self { buf: [0; 256], len: 0 }
    }

    /// The bytes as they are.
    fn s(&mut self, b: &[u8]) -> &mut Self {
        for &x in b {
            if self.len < self.buf.len() {
                self.buf[self.len] = x;
            }
            self.len += 1;
        }
        self
    }

    /// Each byte as one UTF-16LE unit, which is what a wide output makes
    /// of every character up to U+00FF.
    fn wide(&mut self, b: &[u8]) -> &mut Self {
        for &x in b {
            self.s(&[x, 0]);
        }
        self
    }

    /// Each byte as one UCS-4LE unit.
    fn quad(&mut self, b: &[u8]) -> &mut Self {
        for &x in b {
            self.s(&[x, 0, 0, 0]);
        }
        self
    }

    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// `<r a="e-acute">cjk-zhong</r>` with its declaration: one document
/// that shows the encoding's name, a character the encoding may have a
/// byte of its own for, and one that no single-byte encoding has.
fn declared(c: &mut Checks, o: Obj, out: &Out, enc: &str, has_e9: bool) -> Result<(), u32> {
    let w = writing_obj(c, &[], o)?;
    c.hr(start_document(w, STANDALONE_OMIT), S_OK)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(attr(w, None, Some("a"), None, Some("\u{e9}")), S_OK)?;
    c.hr(string(w, Some("\u{4e2d}")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    let mut want = Build::new();
    want.s(b"<?xml version=\"1.0\" encoding=\"")
        .s(enc.as_bytes())
        .s(b"\"?><r a=\"")
        .s(if has_e9 { &b"\xe9"[..] } else { b"&#xE9;" })
        .s(b"\">&#x4E2D;</r>");
    doc(c, enc, out, want.bytes())
}

/// The same document through a wide output, where every character has
/// units of its own and nothing is escaped.
fn declared_wide(c: &mut Checks, o: Obj, out: &Out, says: &str, quad: bool) -> Result<(), u32> {
    let w = writing_obj(c, &[], o)?;
    c.hr(start_document(w, STANDALONE_OMIT), S_OK)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(attr(w, None, Some("a"), None, Some("\u{e9}")), S_OK)?;
    c.hr(string(w, Some("\u{4e2d}")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    let head = b"<?xml version=\"1.0\" encoding=\"";
    let middle = b"\"?><r a=\"\xe9\">";
    let mut want = Build::new();
    if quad {
        want.s(b"\xff\xfe\x00\x00")
            .quad(head)
            .quad(says.as_bytes())
            .quad(middle)
            .s(b"\x2d\x4e\x00\x00")
            .quad(b"</r>");
    } else {
        want.s(b"\xff\xfe")
            .wide(head)
            .wide(says.as_bytes())
            .wide(middle)
            .s(b"\x2d\x4e")
            .wide(b"</r>");
    }
    doc(c, says, out, want.bytes())
}

/// The object both creators make: what they refuse, what they ask of
/// the stream, what the object answers to, and whose reference is
/// whose.
fn output_object(c: &mut Checks) -> Result<(), u32> {
    // No stream, or nowhere to put the answer: E_INVALIDARG, and the out
    // value is left exactly as it was.
    let enc = Wide::new("utf-8");
    let mut p: Obj = usize::MAX as Obj;
    // SAFETY: a plain call; the out pointer is ours.
    c.hr(
        unsafe { CreateXmlWriterOutputWithEncodingName(null_mut(), null_mut(), enc.ptr(), &mut p) },
        E_INVALIDARG,
    )?;
    c.eq(p as usize as u64, usize::MAX as u64)?;
    // SAFETY: as above.
    c.hr(
        unsafe { CreateXmlWriterOutputWithEncodingCodePage(null_mut(), null_mut(), 65001, &mut p) },
        E_INVALIDARG,
    )?;
    c.eq(p as usize as u64, usize::MAX as u64)?;

    // A refused create does not touch the stream at all: no reference
    // and not one question, so a program may hand in a stream it is
    // about to give up on.
    let mut out = Out::new();
    // SAFETY: a plain call; the stream is ours.
    c.hr(
        unsafe {
            CreateXmlWriterOutputWithEncodingName(out.obj(), null_mut(), enc.ptr(), null_mut())
        },
        E_INVALIDARG,
    )?;
    // SAFETY: as above.
    c.hr(
        unsafe {
            CreateXmlWriterOutputWithEncodingCodePage(out.obj(), null_mut(), 65001, null_mut())
        },
        E_INVALIDARG,
    )?;
    c.eq(out.refs as u64, 1)?;
    c.eq(u64::from(out.used), 0)?;

    // Creating takes a reference and asks the stream nothing: AddRef and
    // no QueryInterface. A stream learns what is wanted of it when a
    // writer is given the output, and not before.
    let o = named(c, &mut out, "utf-8")?;
    c.eq(out.refs as u64, 2)?;
    c.eq(u64::from(out.used), 1 << 1)?;

    // It is an IUnknown and an output and nothing else.
    for (iid, want) in [
        (&IID_IUNKNOWN, S_OK),
        (&IID_ISTREAM, E_NOINTERFACE),
        (&IID_ISEQUENTIAL_STREAM, E_NOINTERFACE),
        (&IID_IXML_WRITER, E_NOINTERFACE),
        (&IID_IXML_READER, E_NOINTERFACE),
        (&IID_IMARSHAL, E_NOINTERFACE),
    ] {
        let mut q: Obj = usize::MAX as Obj;
        c.hr(call!(o, 0, fn(*const Guid, *mut Obj) -> HResult, iid, &mut q), want)?;
        if want == S_OK {
            c.ok(!q.is_null(), 4)?;
            release(q);
        } else {
            c.ok(q.is_null(), 5)?;
        }
    }

    // SetOutput is where the stream is asked what it is, and the one
    // question it is asked is IStream: an output knows it is an output
    // and does not ask the stream to be one. The writer holds the output
    // and not the stream, so taking the output away gives both
    // references back.
    let w = writing_obj(c, &[(PROP_OMIT_XML_DECLARATION, 1)], o)?;
    c.eq(u64::from(out.used), u64::from(1u32 | (1 << 1) | used::STREAM_IID))?;
    c.ok(out.refs > 2, out.refs as u64)?;
    c.hr(start_element(w, None, Some("a"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    doc(c, "through-an-output", &out, b"<a />")?;
    Line::new()
        .s(NAME.as_bytes())
        .s(b": out refs while written to ")
        .dec(out.refs as u64)
        .s(b"\r\n")
        .print();
    c.hr(set_output(w, null_mut()), S_OK)?;
    c.eq(out.refs as u64, 2)?;
    c.eq(u64::from(release(w)), 0)?;
    c.eq(out.refs as u64, 2)?;
    c.eq(u64::from(release(o)), 0)?;
    c.eq(out.refs as u64, 1)?;
    // Nothing it was asked for was unexpected: a stream reached through
    // an output is never asked whether it is an output.
    c.ok(out.used & used::UNKNOWN_IID == 0, u64::from(out.used))?;
    c.ok(out.used & NEVER == 0, u64::from(out.used))?;

    // The IID of its own, which is the whole difference between an
    // output and a stream. What the output hands back for it is not an
    // IUnknown: it is another pointer whose third slot is no Release --
    // it answers a number that is no count and gives nothing back -- so
    // a caller cannot let go of what it asked for, and the output stays
    // alive with the stream still in its hands. That is why this case
    // gets an output of its own to leak.
    let mut leaked = Out::new();
    let o = named(c, &mut leaked, "utf-8")?;
    let mut q: Obj = usize::MAX as Obj;
    c.hr(call!(o, 0, fn(*const Guid, *mut Obj) -> HResult, &IID_IXML_WRITER_OUTPUT, &mut q), S_OK)?;
    c.ok(!q.is_null(), 6)?;
    c.ok(q != o, q as usize as u64)?;
    c.eq(u64::from(release(o)), 1)?;
    c.eq(leaked.refs as u64, 2)?;

    // A raw stream, for the other half of that: the writer asks it for
    // the output IID first, and that refusal is the one `unknown` keeps.
    let mut raw = Out::new();
    let w = writing_obj(c, &[(PROP_OMIT_XML_DECLARATION, 1)], raw.obj())?;
    c.ok(raw.used & used::UNKNOWN_IID != 0, u64::from(raw.used))?;
    c.ok(raw.unknown == IID_IXML_WRITER_OUTPUT, u64::from(raw.used))?;
    c.eq(u64::from(release(w)), 0)?;

    // An object that is no stream is taken by the creator all the same,
    // since the creator asks nothing: it is SetOutput that finds out.
    // The output is asked for a stream, has none, and every write is
    // E_UNEXPECTED while Flush is S_OK -- as for a writer with no output
    // at all.
    let mut plain = Plain { vtable: &PLAIN_VTABLE, refs: 1 };
    let p = &mut plain as *mut Plain as Obj;
    let mut o: Obj = null_mut();
    // SAFETY: a plain call; both pointers are ours.
    c.hr(unsafe { CreateXmlWriterOutputWithEncodingName(p, null_mut(), enc.ptr(), &mut o) }, S_OK)?;
    c.eq(plain.refs as u64, 2)?;
    let w = writer(c)?;
    c.hr(set_output(w, o), E_NOINTERFACE)?;
    c.hr(start_element(w, None, Some("a"), None), E_UNEXPECTED)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    c.eq(u64::from(release(o)), 0)?;
    c.eq(plain.refs as u64, 1)
}

/// What the declaration says, which is the one thing an implementation
/// cannot work out for itself: a name is echoed as it was given, and a
/// code page has a name of its own.
fn output_declaration(c: &mut Checks) -> Result<(), u32> {
    // A code page, the name it declares, and whether that encoding has a
    // byte for U+00E9.
    for (page, says, has_e9) in [
        (1250u32, "WINDOWS-1250", true),
        (1251, "WINDOWS-1251", false),
        (1252, "WINDOWS-1252", true),
        (1253, "WINDOWS-1253", false),
        (1254, "WINDOWS-1254", true),
        (1255, "WINDOWS-1255", false),
        (1256, "WINDOWS-1256", true),
        (1257, "WINDOWS-1257", true),
        (1258, "WINDOWS-1258", true),
        (20127, "us-ascii", false),
        (28591, "iso-8859-1", true),
        (28592, "iso-8859-2", true),
        (28593, "iso-8859-3", true),
        (28594, "iso-8859-4", true),
        (28595, "iso-8859-5", false),
        (28596, "iso-8859-6", false),
        (28597, "iso-8859-7", false),
        (28598, "iso-8859-8", false),
        (28599, "iso-8859-9", true),
    ] {
        let mut out = Out::new();
        let o = by_page(c, &mut out, page)?;
        declared(c, o, &out, says, has_e9)?;
        c.eq(u64::from(release(o)), 0)?;
    }

    // A name, which comes back exactly as it was given -- its case
    // included, since the writer echoes the name and does not look one
    // up to print it.
    for (name, has_e9) in [
        ("windows-1250", true),
        ("windows-1251", false),
        ("windows-1252", true),
        ("windows-1253", false),
        ("windows-1254", true),
        ("windows-1255", false),
        ("windows-1256", true),
        ("windows-1257", true),
        ("windows-1258", true),
        ("us-ascii", false),
        ("iso-8859-1", true),
        ("iso-8859-2", true),
        ("iso-8859-3", true),
        ("iso-8859-4", true),
        ("iso-8859-5", false),
        ("iso-8859-6", false),
        ("iso-8859-7", false),
        ("iso-8859-8", false),
        ("iso-8859-9", true),
        ("WINDOWS-1252", true),
        ("ISO-8859-1", true),
        ("Us-Ascii", false),
    ] {
        let mut out = Out::new();
        let o = named(c, &mut out, name)?;
        declared(c, o, &out, name, has_e9)?;
        c.eq(u64::from(release(o)), 0)?;
    }

    // UTF-8, where both characters have bytes of their own.
    for (page, name) in [(Some(65001u32), "UTF-8"), (None, "utf-8"), (None, "unicode-1-1-utf-8")] {
        let mut out = Out::new();
        let o = match page {
            Some(p) => by_page(c, &mut out, p)?,
            None => named(c, &mut out, name)?,
        };
        let w = writing_obj(c, &[], o)?;
        c.hr(start_document(w, STANDALONE_OMIT), S_OK)?;
        c.hr(start_element(w, None, Some("r"), None), S_OK)?;
        c.hr(attr(w, None, Some("a"), None, Some("\u{e9}")), S_OK)?;
        c.hr(string(w, Some("\u{4e2d}")), S_OK)?;
        c.hr(end_document(w), S_OK)?;
        c.hr(flush(w), S_OK)?;
        c.eq(u64::from(release(w)), 0)?;
        let mut want = Build::new();
        want.s(b"<?xml version=\"1.0\" encoding=\"")
            .s(name.as_bytes())
            .s(b"\"?><r a=\"\xc3\xa9\">\xe4\xb8\xad</r>");
        doc(c, name, &out, want.bytes())?;
        c.eq(u64::from(release(o)), 0)?;
    }

    // And the wide ones, which begin with their mark.
    for (page, name, says) in [
        (Some(1200u32), "", "UTF-16"),
        (None, "utf-16", "utf-16"),
        (None, "ucs-2", "ucs-2"),
        (None, "iso-10646-ucs-2", "iso-10646-ucs-2"),
    ] {
        let mut out = Out::new();
        let o = match page {
            Some(p) => by_page(c, &mut out, p)?,
            None => named(c, &mut out, name)?,
        };
        declared_wide(c, o, &out, says, false)?;
        c.eq(u64::from(release(o)), 0)?;
    }
    for (page, name, says) in [(Some(12000u32), "", "UCS-4"), (None, "ucs-4", "ucs-4")] {
        let mut out = Out::new();
        let o = match page {
            Some(p) => by_page(c, &mut out, p)?,
            None => named(c, &mut out, name)?,
        };
        declared_wide(c, o, &out, says, true)?;
        c.eq(u64::from(release(o)), 0)?;
    }
    Ok(())
}

/// The mark: who gets one, where it falls, and what turns it off.
fn output_marks(c: &mut Checks) -> Result<(), u32> {
    // ByteOrderMark is TRUE by default and only a wide encoding acts on
    // it: a single-byte one never writes a mark, whatever it says.
    for (name, mark, want) in [
        ("utf-8", 1isize, &b"<r />"[..]),
        ("utf-8", 0, b"<r />"),
        ("windows-1252", 1, b"<r />"),
        ("windows-1252", 0, b"<r />"),
        ("us-ascii", 1, b"<r />"),
        ("utf-16", 1, b"\xff\xfe<\x00r\x00 \x00/\x00>\x00"),
        ("utf-16", 0, b"<\x00r\x00 \x00/\x00>\x00"),
        (
            "ucs-4",
            1,
            b"\xff\xfe\x00\x00<\x00\x00\x00r\x00\x00\x00 \x00\x00\x00/\x00\x00\x00>\x00\x00\x00",
        ),
        ("ucs-4", 0, b"<\x00\x00\x00r\x00\x00\x00 \x00\x00\x00/\x00\x00\x00>\x00\x00\x00"),
    ] {
        let mut out = Out::new();
        let o = named(c, &mut out, name)?;
        let props = [(PROP_OMIT_XML_DECLARATION, 1), (PROP_BYTE_ORDER_MARK, mark)];
        let w = writing_obj(c, &props, o)?;
        c.hr(start_element(w, None, Some("r"), None), S_OK)?;
        c.hr(end_document(w), S_OK)?;
        c.hr(flush(w), S_OK)?;
        c.eq(u64::from(release(w)), 0)?;
        doc(c, name, &out, want)?;
        c.eq(u64::from(release(o)), 0)?;
    }

    // When the mark is decided: where the first bytes are written,
    // and not at SetOutput. ByteOrderMark set after the output is taken
    // (S_OK) and decides, both ways round; set after a write it is
    // refused (E_ACCESSDENIED) and the mark has already gone out. This
    // is the order Word's package writer uses -- SetOutput, then
    // OmitXmlDeclaration and ByteOrderMark -- and a writer that decided
    // at SetOutput put two bytes in front of every part it wrote
    // (ROADMAP OF).
    for (before, after, want) in [
        (None, Some(0isize), &b"<\x00r\x00 \x00/\x00>\x00"[..]),
        (Some(0isize), Some(1), b"\xff\xfe<\x00r\x00 \x00/\x00>\x00"),
    ] {
        let mut out = Out::new();
        let o = named(c, &mut out, "utf-16")?;
        let w = writer(c)?;
        c.hr(set_prop(w, PROP_OMIT_XML_DECLARATION, 1), S_OK)?;
        if let Some(v) = before {
            c.hr(set_prop(w, PROP_BYTE_ORDER_MARK, v), S_OK)?;
        }
        c.hr(set_output(w, o), S_OK)?;
        if let Some(v) = after {
            c.hr(set_prop(w, PROP_BYTE_ORDER_MARK, v), S_OK)?;
        }
        c.hr(start_element(w, None, Some("r"), None), S_OK)?;
        c.hr(end_document(w), S_OK)?;
        c.hr(flush(w), S_OK)?;
        c.eq(u64::from(release(w)), 0)?;
        doc(c, "mark set after the output", &out, want)?;
        c.eq(u64::from(release(o)), 0)?;
    }

    let mut out = Out::new();
    let o = named(c, &mut out, "utf-16")?;
    let w = writing_obj(c, &[(PROP_OMIT_XML_DECLARATION, 1)], o)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(set_prop(w, PROP_BYTE_ORDER_MARK, 0), E_ACCESSDENIED)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "mark off after a write", &out, b"\xff\xfe<\x00r\x00 \x00/\x00>\x00")?;
    c.eq(u64::from(release(o)), 0)?;

    // The mark belongs to SetOutput and not to the output: the same
    // output set twice writes a second mark, in the middle.
    let mut out = Out::new();
    let o = named(c, &mut out, "utf-16")?;
    let w = writing_obj(c, &[(PROP_OMIT_XML_DECLARATION, 1)], o)?;
    c.hr(start_element(w, None, Some("a"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.hr(set_output(w, o), S_OK)?;
    c.hr(start_element(w, None, Some("b"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(
        c,
        "two-marks",
        &out,
        b"\xff\xfe<\x00a\x00 \x00/\x00>\x00\xff\xfe<\x00b\x00 \x00/\x00>\x00",
    )?;
    c.eq(u64::from(release(o)), 0)?;
    c.eq(out.refs as u64, 1)?;

    // Indenting through an output, where the declaration ends a line of
    // its own.
    let mut out = Out::new();
    let o = named(c, &mut out, "windows-1252")?;
    let w = writing_obj(c, &[(PROP_INDENT, 1)], o)?;
    c.hr(start_document(w, STANDALONE_OMIT), S_OK)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(start_element(w, None, Some("c"), None), S_OK)?;
    c.hr(string(w, Some("\u{e9}")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(
        c,
        "indented-1252",
        &out,
        b"<?xml version=\"1.0\" encoding=\"windows-1252\"?>\r\n<r>\r\n  <c>\xe9</c>\r\n</r>",
    )?;
    c.eq(u64::from(release(o)), 0)
}

/// A character the encoding has no byte for. Where a reference is
/// allowed the writer writes one; where none is -- a name, raw text, a
/// comment, CDATA, the text of a PI -- the write itself is S_OK and the
/// encoder dies on that character.
fn output_limits(c: &mut Checks) -> Result<(), u32> {
    // Where a reference is allowed: an attribute value and character
    // data. A character above the sixteen-bit range becomes one
    // reference for the whole code point and not two for its halves.
    let mut out = Out::new();
    let o = named(c, &mut out, "us-ascii")?;
    let w = writing_obj(c, &[(PROP_OMIT_XML_DECLARATION, 1)], o)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(attr(w, None, Some("a"), None, Some("\u{4e2d}\t")), S_OK)?;
    c.hr(string(w, Some("\u{e9}\u{4e2d}")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "ascii-references", &out, b"<r a=\"&#x4E2D;&#x9;\">&#xE9;&#x4E2D;</r>")?;
    c.eq(u64::from(release(o)), 0)?;

    let mut out = Out::new();
    let o = named(c, &mut out, "us-ascii")?;
    let w = writing_obj(c, &[(PROP_OMIT_XML_DECLARATION, 1)], o)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(string(w, Some("\u{1f600}")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "ascii-astral", &out, b"<r>&#x1F600;</r>")?;
    c.eq(u64::from(release(o)), 0)?;

    // A name, where no reference is allowed: the start tag is written
    // and then the hand-over fails. The second hand-over writes the
    // bytes up to the character that stopped the encoder -- "<r" and not
    // "<r>" -- and the writer's own place in the document is untouched,
    // so the end element is S_OK and a second root is refused for being
    // a second root.
    let mut out = Out::new();
    let o = named(c, &mut out, "us-ascii")?;
    let w = writing_obj(c, &[(PROP_OMIT_XML_DECLARATION, 1)], o)?;
    c.hr(start_element(w, None, Some("r\u{4e2d}"), None), S_OK)?;
    c.hr(flush(w), E_FAIL)?;
    c.eq(out.len as u64, 0)?;
    c.hr(flush(w), S_OK)?;
    doc(c, "dead-prefix", &out, b"<r")?;
    c.hr(end_element(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.hr(start_element(w, None, Some("q"), None), WR_E_INVALIDACTION)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "dead-after-release", &out, b"<r")?;
    c.eq(out.refs as u64, 2)?;
    c.eq(u64::from(release(o)), 0)?;
    c.eq(out.refs as u64, 1)?;

    // The same, with bytes already handed over: what came before the
    // character stands, what comes after is dropped, and every later
    // hand-over is S_OK with nothing to do.
    let mut out = Out::new();
    let o = named(c, &mut out, "us-ascii")?;
    let w = writing_obj(c, &[(PROP_OMIT_XML_DECLARATION, 1)], o)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(out.len as u64, 2)?;
    c.hr(raw(w, Some("\u{4e2d}")), S_OK)?;
    c.hr(flush(w), E_FAIL)?;
    c.eq(out.len as u64, 2)?;
    c.hr(raw(w, Some("ok")), S_OK)?;
    c.hr(flush(w), S_OK)?;
    doc(c, "dead-mid-document", &out, b"<r>")?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "dead-mid-after-release", &out, b"<r>")?;
    c.eq(u64::from(release(o)), 0)?;

    // A comment, in an encoding that had the character before it in
    // text. The failing hand-over writes nothing, and the one after it
    // writes the prefix the encoder did take -- down to the comment's
    // opening delimiter, which went through before the character that
    // killed it. Releasing the writer is that next hand-over.
    let mut out = Out::new();
    let o = named(c, &mut out, "iso-8859-1")?;
    let w = writing_obj(c, &[(PROP_OMIT_XML_DECLARATION, 1)], o)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(string(w, Some("\u{e9}")), S_OK)?;
    c.hr(flush(w), S_OK)?;
    doc(c, "latin1-text", &out, b"<r>\xe9")?;
    c.hr(comment(w, Some("\u{141}")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), E_FAIL)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "latin1-dead-comment", &out, b"<r>\xe9<!--")?;
    c.eq(u64::from(release(o)), 0)?;

    // A new output gives the writer a new encoder and it writes whole
    // again: what died was the encoder and not the writer. The old
    // stream keeps what could be encoded, which SetOutput hands over on
    // its way out.
    let mut out = Out::new();
    let o = named(c, &mut out, "us-ascii")?;
    let w = writing_obj(c, &[(PROP_OMIT_XML_DECLARATION, 1)], o)?;
    c.hr(start_element(w, None, Some("r\u{4e2d}"), None), S_OK)?;
    c.hr(flush(w), E_FAIL)?;
    c.eq(out.len as u64, 0)?;
    let mut fresh = Out::new();
    let o2 = named(c, &mut fresh, "utf-8")?;
    c.hr(set_output(w, o2), S_OK)?;
    c.hr(start_element(w, None, Some("q"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "revived", &fresh, b"<q />")?;
    doc(c, "revived-old-stream", &out, b"<r")?;
    c.eq(u64::from(release(o)), 0)?;
    c.eq(u64::from(release(o2)), 0)
}

/// An encoding XmlLite does not know. Nothing says so until a write is
/// asked for, and then every write says it; the properties are never
/// locked, because nothing was ever written; and a good output puts the
/// writer back to work.
fn output_unknown(c: &mut Checks) -> Result<(), u32> {
    for (label, name, page) in [
        ("a name nothing knows", Some("bogus"), None),
        ("an empty name", Some(""), None),
        ("utf8", Some("utf8"), None),
        ("cp1252", Some("cp1252"), None),
        ("1252", Some("1252"), None),
        ("ANSI", Some("ANSI"), None),
        ("latin1", Some("latin1"), None),
        ("iso-8859-15", Some("iso-8859-15"), None),
        ("x-cp1250", Some("x-cp1250"), None),
        ("utf-16be", Some("utf-16be"), None),
        ("utf-16le", Some("utf-16le"), None),
        ("ucs-4le", Some("ucs-4le"), None),
        ("utf-32", Some("utf-32"), None),
        ("csUnicode", Some("csUnicode"), None),
        ("a leading space", Some(" utf-8"), None),
        ("code page 0", None, Some(0u32)),
        ("code page 1", None, Some(1)),
        ("code page 437", None, Some(437)),
        ("code page 932", None, Some(932)),
        ("code page 1201", None, Some(1201)),
        ("code page 65000", None, Some(65000)),
        ("code page 99999", None, Some(99999)),
    ] {
        let mut out = Out::new();
        let o = match name {
            Some(n) => named(c, &mut out, n)?,
            None => by_page(c, &mut out, page.unwrap_or(0))?,
        };
        c.eq(out.refs as u64, 2)?;
        let w = writing_obj(c, &[], o)?;
        // The stream is asked what it is all the same.
        c.ok(out.used & used::STREAM_IID != 0, u64::from(out.used))?;
        c.hr(start_document(w, STANDALONE_OMIT), MX_E_ENCODING)?;
        c.hr(start_element(w, None, Some("r"), None), MX_E_ENCODING)?;
        c.hr(string(w, Some("x")), MX_E_ENCODING)?;
        c.hr(end_document(w), MX_E_ENCODING)?;
        c.hr(flush(w), S_OK)?;
        c.eq(out.len as u64, 0)?;
        // Nothing was written, so the properties are still open, where an
        // encoding that works locks them with its first byte.
        let (hr, v) = get_prop(w, PROP_BYTE_ORDER_MARK);
        c.hr(hr, S_OK)?;
        c.eq(v as u64, 1)?;
        c.hr(set_prop(w, PROP_INDENT, 1), S_OK)?;
        // And a good output is all the writer needs.
        let mut fresh = Out::new();
        let o2 = named(c, &mut fresh, "utf-8")?;
        c.hr(set_output(w, o2), S_OK)?;
        c.hr(start_element(w, None, Some("q"), None), S_OK)?;
        c.hr(end_document(w), S_OK)?;
        c.hr(flush(w), S_OK)?;
        c.eq(u64::from(release(w)), 0)?;
        doc(c, label, &fresh, b"<q />")?;
        c.eq(out.len as u64, 0)?;
        c.eq(u64::from(release(o)), 0)?;
        c.eq(u64::from(release(o2)), 0)?;
    }

    // An encoding that works does lock them: the first write is what
    // locks a writer's properties, and here it is a byte on the stream.
    let mut out = Out::new();
    let o = named(c, &mut out, "utf-8")?;
    let w = writing_obj(c, &[], o)?;
    c.hr(start_document(w, STANDALONE_OMIT), S_OK)?;
    c.hr(start_element(w, None, Some("r"), None), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    c.hr(flush(w), S_OK)?;
    c.hr(set_prop(w, PROP_INDENT, 1), E_ACCESSDENIED)?;
    c.eq(u64::from(release(w)), 0)?;
    doc(c, "locked", &out, b"<?xml version=\"1.0\" encoding=\"utf-8\"?><r />")?;
    c.eq(u64::from(release(o)), 0)
}

/// One output, two writers. Nothing in an output is one writer's own:
/// both write to the same stream, one after the other, and the second
/// one's SetOutput writes a mark of its own in the middle.
fn output_sharing(c: &mut Checks) -> Result<(), u32> {
    let mut out = Out::new();
    let o = named(c, &mut out, "utf-16")?;
    let first = writing_obj(c, &[(PROP_OMIT_XML_DECLARATION, 1)], o)?;
    c.hr(start_element(first, None, Some("a"), None), S_OK)?;
    c.hr(end_document(first), S_OK)?;
    c.hr(flush(first), S_OK)?;
    let second = writing_obj(c, &[(PROP_OMIT_XML_DECLARATION, 1)], o)?;
    Line::new()
        .s(NAME.as_bytes())
        .s(b": out refs with two writers ")
        .dec(out.refs as u64)
        .s(b"\r\n")
        .print();
    c.ok(out.refs > 2, out.refs as u64)?;
    c.hr(start_element(second, None, Some("b"), None), S_OK)?;
    c.hr(end_document(second), S_OK)?;
    c.hr(flush(second), S_OK)?;
    doc(
        c,
        "shared-output",
        &out,
        b"\xff\xfe<\x00a\x00 \x00/\x00>\x00\xff\xfe<\x00b\x00 \x00/\x00>\x00",
    )?;
    // The first writer is where it was: its document is finished, which
    // is why it will not start another element, and the second writer
    // taking the output is not what did that.
    c.hr(start_element(first, None, Some("c"), None), WR_E_INVALIDACTION)?;
    c.hr(flush(first), S_OK)?;
    c.eq(u64::from(release(first)), 0)?;
    c.eq(u64::from(release(second)), 0)?;
    c.eq(out.refs as u64, 2)?;
    c.eq(u64::from(release(o)), 0)?;
    c.eq(out.refs as u64, 1)
}

/// Every case, in the order they are written above.
/// Where a start tag's namespace declarations go.
///
/// A tag's declarations are not written where they are called for: the
/// attributes a program writes into the tag come first, and every
/// `xmlns` the tag needed comes after them: the ones its attributes'
/// namespaces needed first, in the order they were needed, and the
/// element's own last of all. A program that writes a document and reads it
/// back gets its attributes in that order, so this is what a writer
/// and a reader of the same library have to agree on
/// ([`round_trip`]).
fn declaration_order(c: &mut Checks) -> Result<(), u32> {
    // The element's own namespace, with a plain attribute after it.
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("r"), Some("urn:e")), S_OK)?;
    c.hr(attr(w, None, Some("a"), None, Some("1")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    release(w);
    doc(c, "order-element-ns", &out, b"<r a=\"1\" xmlns=\"urn:e\" />")?;

    // The element's own and an attribute's, which needs a prefix
    // invented for it.
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("r"), Some("urn:e")), S_OK)?;
    c.hr(attr(w, None, Some("a"), Some("urn:a"), Some("1")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    release(w);
    doc(c, "order-both", &out, b"<r p1:a=\"1\" xmlns:p1=\"urn:a\" xmlns=\"urn:e\" />")?;

    // A prefixed element, whose declaration goes the same way.
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, Some("q"), Some("r"), Some("urn:q")), S_OK)?;
    c.hr(attr(w, None, Some("a"), None, Some("1")), S_OK)?;
    c.hr(attr(w, None, Some("b"), None, Some("2")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    release(w);
    doc(c, "order-prefixed", &out, b"<q:r a=\"1\" b=\"2\" xmlns:q=\"urn:q\" />")?;

    // An explicit xmlns attribute is an attribute, and keeps the place
    // the program wrote it in.
    let mut out = Out::new();
    let w = writing(c, &[(PROP_OMIT_XML_DECLARATION, 1)], &mut out)?;
    c.hr(start_element(w, None, Some("r"), Some("urn:e")), S_OK)?;
    c.hr(attr(w, Some("xmlns"), Some("p"), None, Some("urn:p")), S_OK)?;
    c.hr(attr(w, None, Some("a"), None, Some("1")), S_OK)?;
    c.hr(end_document(w), S_OK)?;
    release(w);
    doc(c, "order-explicit", &out, b"<r xmlns:p=\"urn:p\" a=\"1\" xmlns=\"urn:e\" />")
}

/// A document a writer produced, read straight back by a reader.
///
/// Word does exactly this: an `office_word` run has three
/// `CreateXmlWriterOutput utf-16` creates, each followed by the writer
/// handing its bytes over and then a `SetInput` of just those bytes
/// plus the mark. So a writer and a reader of the same library that
/// disagree hand a program its own document back corrupt, which is a
/// failure no case checking one half of the library can see.
///
/// Every encoding the writer can be given a mark for is round-tripped,
/// since the mark is what a reader has to recognise: UTF-16 writes a
/// two-byte mark and the text in two-byte units, UTF-8 a three-byte
/// one, and us-ascii none at all.
fn round_trip(c: &mut Checks) -> Result<(), u32> {
    // What Windows wrote for each, byte for byte: an element's own
    // namespace is declared after the attributes written into it and
    // not before them, which is the order a program reading the
    // attributes back by position gets.
    let want: &[(&str, &[u8])] = &[
        (
            "utf-8",
            b"<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?><Types PartName=\"/word/document.xml\" xmlns=\"urn:ct\">text</Types>",
        ),
        (
            "us-ascii",
            b"<?xml version=\"1.0\" encoding=\"us-ascii\" standalone=\"yes\"?><Types PartName=\"/word/document.xml\" xmlns=\"urn:ct\">text</Types>",
        ),
    ];
    for enc in ["utf-16", "utf-8", "us-ascii"] {
        let mut out = Out::new();
        let o = named(c, &mut out, enc)?;
        let w = writing_obj(c, &[], o)?;
        c.hr(start_document(w, STANDALONE_YES), S_OK)?;
        c.hr(start_element(w, None, Some("Types"), Some("urn:ct")), S_OK)?;
        c.hr(attr(w, None, Some("PartName"), None, Some("/word/document.xml")), S_OK)?;
        c.hr(chars(w, "text"), S_OK)?;
        c.hr(end_element(w), S_OK)?;
        c.hr(end_document(w), S_OK)?;
        c.hr(flush(w), S_OK)?;
        release(w);
        // Releasing the writer gave the output back; the bytes are the
        // stream's, and are printed whether or not the read works.
        release_obj(o);
        wrote(enc, &out);
        for &(which, bytes) in want {
            if which == enc {
                doc(c, enc, &out, bytes)?;
            }
        }

        // The bytes a reader is handed outlive the writer's stream, so
        // they are copied where a stream can keep them.
        let bytes = keep(&out);
        let mut back = Stream::new(bytes);
        let reader = reader_over(c, &mut back)?;
        let mut nodes = 0u32;
        let mut element = false;
        let mut text = false;
        loop {
            let mut ty = 0xdead_beefu32;
            let hr = call!(reader, READ, fn(*mut u32) -> HResult, &mut ty);
            if hr == S_FALSE {
                break;
            }
            // The one check this case exists for: a document the
            // library wrote is a document it reads, every node of it.
            if hr != S_OK {
                refused(enc, nodes, hr);
                c.hr(hr, S_OK)?;
                break;
            }
            nodes += 1;
            if ty == NODE_ELEMENT {
                element = true;
                let (hr, p, len) = read_string(reader, GET_LOCAL_NAME);
                c.hr(hr, S_OK)?;
                c.text(p, len, "Types")?;
                let name = Wide::new("PartName");
                let by_name = call!(
                    reader,
                    MOVE_TO_ATTRIBUTE_BY_NAME,
                    fn(*const u16, *const u16) -> HResult,
                    name.ptr(),
                    null_mut()
                );
                c.hr(by_name, S_OK)?;
                let (hr, p, len) = read_string(reader, GET_VALUE);
                c.hr(hr, S_OK)?;
                c.text(p, len, "/word/document.xml")?;
                c.hr(call!(reader, MOVE_TO_ELEMENT, fn() -> HResult,), S_OK)?;
            }
            if ty == NODE_TEXT {
                text = true;
                let (hr, p, len) = read_string(reader, GET_VALUE);
                c.hr(hr, S_OK)?;
                c.text(p, len, "text")?;
            }
            if nodes > 64 {
                break;
            }
        }
        read_back(enc, nodes);
        c.ok(element, u64::from(nodes))?;
        c.ok(text, u64::from(nodes))?;
        c.eq(u64::from(call!(reader, RELEASE, fn() -> u32,)), 0)?;
    }
    Ok(())
}

/// What a round trip wrote, as a `wrote` line: printed whether or not
/// the read of it works, so a run that fails says which document
/// failed and not only that one did.
fn wrote(enc: &str, out: &Out) {
    Line::new()
        .s(NAME.as_bytes())
        .s(b": wrote ")
        .s(enc.as_bytes())
        .s(b" ")
        .dec(out.len as u64)
        .s(b" bytes \"")
        .esc(out.bytes())
        .s(b"\"\r\n")
        .print();
}

/// How many nodes the read of it gave.
fn read_back(enc: &str, nodes: u32) {
    Line::new()
        .s(NAME.as_bytes())
        .s(b": read back ")
        .s(enc.as_bytes())
        .s(b" ")
        .dec(u64::from(nodes))
        .s(b" node(s)\r\n")
        .print();
}

/// The gap a failed round trip is: which encoding, how far the read
/// got and what it answered. A reader that refuses what the writer
/// produced says so here by name, since what a program sees is its own
/// document reported corrupt.
fn refused(enc: &str, nodes: u32, hr: HResult) {
    Line::new()
        .s(NAME.as_bytes())
        .s(b": the reader refused the writer's own ")
        .s(enc.as_bytes())
        .s(b" document after ")
        .dec(u64::from(nodes))
        .s(b" node(s), hr 0x")
        .hex(hr as u32 as u64)
        .s(b"\r\n")
        .print();
}

/// The bytes a stream can keep: a reader is handed them after the
/// writer's own stream is gone.
fn keep(out: &Out) -> &'static [u8] {
    let bytes = out.bytes();
    // SAFETY: the program is single-threaded, one round trip is read
    // before the next is written, and the buffer is static.
    unsafe {
        let back = &mut *BACK.get();
        back[..bytes.len()].copy_from_slice(bytes);
        &back[..bytes.len()]
    }
}

/// Where [`keep`] puts them.
static BACK: SyncCell<[u8; CAP]> = SyncCell(UnsafeCell::new([0; CAP]));

/// A static a single-threaded program may hand out.
struct SyncCell<T>(UnsafeCell<T>);

// SAFETY: the program is single-threaded.
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// A reader over `stream`.
fn reader_over(c: &mut Checks, stream: &mut Stream) -> Result<Obj, u32> {
    let mut reader: Obj = null_mut();
    // SAFETY: a plain call; the IID and the out pointer are ours.
    c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut reader, null_mut()) }, S_OK)?;
    c.ok(!reader.is_null(), 0)?;
    c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, stream.obj()), S_OK)?;
    Ok(reader)
}

/// Gives up a reference to an output object, whose vtable is not a
/// writer's ([`release`] is for those).
fn release_obj(o: Obj) -> u32 {
    call!(o, RELEASE, fn() -> u32,)
}

/// The three slots that copy from an `IXmlReader`: WriteNode, which
/// writes the reader's node and everything inside it, WriteNodeShallow,
/// which writes the node alone, and WriteAttributes, which writes the
/// attributes of the element the reader is on into the element the
/// writer has open. What Windows answers, measured:
///
/// - from a reader that has read nothing, WriteNode writes the whole
///   document and reads it to its end, and answers S_FALSE: the code
///   says the reader is at end of file, not that anything went wrong.
///   The copy is the writer's own serialization and not the bytes read,
///   so the declaration carries the writer's encoding name (`UTF-8`)
///   and an empty element is written as the writer writes one (`<e />`);
/// - from a node inside the document it writes that node and what is
///   inside it, leaves the reader on the node after it and answers
///   S_OK. An element carries the namespaces in scope on it, declared
///   again on the copy (`<p:b xmlns:p="urn:p">`);
/// - WriteNodeShallow writes the node and does not move the reader, so
///   an element is left open and what the writer writes next goes
///   inside it. Where the reader has read nothing there is no node and
///   it writes nothing, S_OK; at end of file both answer S_FALSE;
/// - WriteAttributes leaves the reader on the element it read the
///   attributes of, and answers E_UNEXPECTED where that node is not an
///   element (the text inside one);
/// - the `write_default_attributes` flag changes nothing in a document
///   with no DTD to take defaults from;
/// - a writer with no output answers E_UNEXPECTED, except where the
///   call has nothing to write (a shallow copy of no node), and a
///   reader that is not there is E_INVALIDARG in all three.
///
/// A reader with no input is not measured here: XmlLite's own WriteNode
/// faults on one, which is not an answer a program can be held to.
const COPY_DOC: &[u8] = b"<?xml version=\"1.0\" encoding=\"utf-8\"?><!--c--><r a=\"1\" xmlns:p=\"urn:p\"><p:b>t</p:b><e/><?pi v?><![CDATA[<raw>]]></r>";

/// What the whole of [`COPY_DOC`] is, written again by the writer.
const COPY_WHOLE: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><!--c--><r a=\"1\" xmlns:p=\"urn:p\"><p:b>t</p:b><e /><?pi v?><![CDATA[<raw>]]></r>";

fn write_node(w: Obj, r: Obj, defaults: i32) -> HResult {
    call!(w, WRITE_NODE, fn(Obj, i32) -> HResult, r, defaults)
}

fn write_node_shallow(w: Obj, r: Obj, defaults: i32) -> HResult {
    call!(w, WRITE_NODE_SHALLOW, fn(Obj, i32) -> HResult, r, defaults)
}

fn write_attributes(w: Obj, r: Obj, defaults: i32) -> HResult {
    call!(w, WRITE_ATTRIBUTES, fn(Obj, i32) -> HResult, r, defaults)
}

fn read_one(r: Obj) -> HResult {
    let mut ty = 0u32;
    call!(r, READ, fn(*mut u32) -> HResult, &mut ty)
}

/// Reads until the reader is on an element of this name; says whether
/// it got there.
fn read_to(r: Obj, local: &str) -> bool {
    for _ in 0..24 {
        if read_one(r) != S_OK {
            return false;
        }
        if node_type(r) == NODE_ELEMENT {
            let (_, p, _) = read_string(r, GET_LOCAL_NAME);
            if wstr_is(p, local) {
                return true;
            }
        }
    }
    false
}

fn node_type(r: Obj) -> u32 {
    let mut ty = 0xffff_ffffu32;
    let _ = call!(r, GET_NODE_TYPE, fn(*mut u32) -> HResult, &mut ty);
    ty
}

/// Where the reader stands: its node type, the local name it carries
/// and whether it is at end of file.
fn reader_at(c: &mut Checks, r: Obj, ty: u32, local: &str, eof: bool) -> Result<(), u32> {
    c.eq(node_type(r) as u64, ty as u64)?;
    let (_, p, _) = read_string(r, GET_LOCAL_NAME);
    c.ok(wstr_is(p, local), 0)?;
    c.eq(u64::from(call!(r, IS_EOF, fn() -> i32,) != 0), u64::from(eof))
}

fn copy(c: &mut Checks) -> Result<(), u32> {
    // The reader properties past the documented seven, which Office
    // asks the reader for (property 18, on Excel's way up): every one
    // of them is E_NOTIMPL to set and to read, measured.
    for which in [8u32, 18, 23] {
        let mut rd: Obj = null_mut();
        // SAFETY: a plain call; the IID and the out pointer are ours.
        c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut rd, null_mut()) }, S_OK)?;
        c.hr(call!(rd, SET_PROPERTY, fn(u32, isize) -> HResult, which, 6), E_NOTIMPL)?;
        let mut got: isize = -1;
        c.hr(call!(rd, GET_PROPERTY, fn(u32, *mut isize) -> HResult, which, &mut got), E_NOTIMPL)?;
        c.eq(got as u64, u64::MAX)?;
        release(rd);
    }
    // A child that leaves its parent's default namespace is written
    // `xmlns=""`, and that is a declaration a copy writes and a program
    // calling WriteAttributeString is refused where a default namespace
    // is in scope -- so the two paths differ, measured on both:
    // Windows' copy carries it, and its writer refuses it, while the
    // empty declaration where no default namespace is in scope says
    // what is already so and is written.
    {
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(start_element(w, None, Some("b"), None), S_OK)?;
        c.hr(attr(w, None, Some("xmlns"), None, Some("")), S_OK)?;
        c.hr(end_element(w), S_OK)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "empty default", &out, b"<b xmlns=\"\" />")?;
        release(w);
    }
    {
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(start_element(w, None, Some("r"), Some("urn:d")), S_OK)?;
        c.hr(start_element(w, None, Some("c"), None), S_OK)?;
        c.hr(attr(w, None, Some("xmlns"), None, Some("")), WR_E_NSPREFIXDECLARED)?;
        c.hr(end_element(w), S_OK)?;
        c.hr(end_element(w), S_OK)?;
        c.hr(flush(w), S_OK)?;
        // The element inside is written without the declaration the
        // call was refused: XmlLite writes no reset of its own.
        doc(c, "reset inside", &out, b"<r xmlns=\"urn:d\"><c /></r>")?;
        release(w);
    }
    {
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(start_element(w, None, Some("r"), Some("urn:d")), S_OK)?;
        c.hr(start_element(w, None, Some("c"), None), S_OK)?;
        c.hr(end_element(w), S_OK)?;
        c.hr(end_element(w), S_OK)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "reset silent", &out, b"<r xmlns=\"urn:d\"><c /></r>")?;
        release(w);
    }
    for (what, source, want) in [
        (
            "node reset",
            &b"<r xmlns=\"urn:d\"><c xmlns=\"\"/></r>"[..],
            &b"<r xmlns=\"urn:d\"><c xmlns=\"\" /></r>"[..],
        ),
        (
            "node reset attrs",
            &b"<r xmlns=\"urn:d\"><c xmlns=\"\" a=\"1\"><d/></c></r>"[..],
            &b"<r xmlns=\"urn:d\"><c xmlns=\"\" a=\"1\"><d /></c></r>"[..],
        ),
    ] {
        let mut st = Stream::new(source);
        let r = reader_over(c, &mut st)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node(w, r, 0), S_FALSE)?;
        c.hr(flush(w), S_OK)?;
        doc(c, what, &out, want)?;
        release(w);
        release(r);
    }
    // An element whose own namespace is declared on the element
    // itself: the copy declares it from the element and reads the
    // declaration again among the attributes, and one declaration is
    // what Windows writes -- where the program put it.
    {
        let mut st = Stream::new(b"<p:b xmlns:p=\"urn:p\" a=\"1\"><c/></p:b>");
        let r = reader_over(c, &mut st)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node(w, r, 0), S_FALSE)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "node ns on element", &out, b"<p:b xmlns:p=\"urn:p\" a=\"1\"><c /></p:b>")?;
        release(w);
        release(r);
    }
    {
        let mut st = Stream::new(b"<b xmlns=\"urn:d\"><c/></b>");
        let r = reader_over(c, &mut st)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node(w, r, 0), S_FALSE)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "node ns default", &out, b"<b xmlns=\"urn:d\"><c /></b>")?;
        release(w);
        release(r);
    }
    // The same prefix declared again inside, for another namespace.
    {
        let mut st = Stream::new(b"<p:b xmlns:p=\"urn:p\"><p:c xmlns:p=\"urn:q\"/></p:b>");
        let r = reader_over(c, &mut st)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node(w, r, 0), S_FALSE)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "node ns again", &out, b"<p:b xmlns:p=\"urn:p\"><p:c xmlns:p=\"urn:q\" /></p:b>")?;
        release(w);
        release(r);
    }
    // A subtree whose prefix is declared above it: the copy carries the
    // declaration, written where a declaration the attributes did not
    // carry goes -- after them.
    {
        let mut st = Stream::new(b"<r xmlns:p=\"urn:p\"><p:b a=\"1\"/></r>");
        let r = reader_over(c, &mut st)?;
        c.ok(read_to(r, "b"), 0)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node(w, r, 0), S_OK)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "node ns above", &out, b"<p:b a=\"1\" xmlns:p=\"urn:p\" />")?;
        reader_at(c, r, NODE_END_ELEMENT, "r", false)?;
        release(w);
        release(r);
    }
    // What the writer answers a program that declares, itself, the
    // namespace the element it opened is in: that is the declaration
    // the tag was going to write, written where the program put it --
    // and any other namespace for that prefix is refused, as is a
    // default namespace on an element that is in none.
    {
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(start_element(w, Some("p"), Some("b"), Some("urn:p")), S_OK)?;
        c.hr(attr(w, Some("xmlns"), Some("p"), None, Some("urn:p")), S_OK)?;
        c.hr(attr(w, None, Some("a"), None, Some("1")), S_OK)?;
        c.hr(end_element(w), S_OK)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "same declaration", &out, b"<p:b xmlns:p=\"urn:p\" a=\"1\" />")?;
        release(w);
    }
    {
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(start_element(w, None, Some("b"), Some("urn:d")), S_OK)?;
        c.hr(attr(w, None, Some("xmlns"), None, Some("urn:d")), S_OK)?;
        c.hr(end_element(w), S_OK)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "same default", &out, b"<b xmlns=\"urn:d\" />")?;
        release(w);
    }
    for (local, ns, value, want) in
        [("b", Some("urn:p"), "urn:q", &b"<p:b"[..]), ("b", Some("urn:p"), "urn:p", &b"<p:b"[..])]
    {
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(start_element(w, Some("p"), Some(local), ns), S_OK)?;
        // The prefix is the element's own only where the namespace is;
        // the second row declares p for the namespace of an element
        // whose own prefix is p, which is the same declaration and is
        // written.
        let hr = attr(w, Some("xmlns"), Some("p"), None, Some(value));
        if value == "urn:p" {
            c.hr(hr, S_OK)?;
        } else {
            c.hr(hr, WR_E_NSPREFIXDECLARED)?;
            c.hr(flush(w), S_OK)?;
            doc(c, "other declaration", &out, want)?;
        }
        release(w);
    }
    for (ns, value) in [(Some("urn:d"), "urn:e"), (None, "urn:x")] {
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(start_element(w, None, Some("b"), ns), S_OK)?;
        c.hr(attr(w, None, Some("xmlns"), None, Some(value)), WR_E_NSPREFIXDECLARED)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "other default", &out, b"<b")?;
        release(w);
    }
    // A reader that has read nothing: the whole document, read to its
    // end, and S_FALSE for the end of file it stopped at. The flag for
    // default attributes changes nothing without a DTD.
    for defaults in [0, 1] {
        let mut st = Stream::new(COPY_DOC);
        let r = reader_over(c, &mut st)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node(w, r, defaults), S_FALSE)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "node whole", &out, COPY_WHOLE)?;
        reader_at(c, r, 0, "", true)?;
        release(w);
        release(r);
    }
    // A node inside the document: that node, what is inside it, the
    // namespaces in scope on it, and the reader left on what comes next.
    {
        let mut st = Stream::new(COPY_DOC);
        let r = reader_over(c, &mut st)?;
        c.ok(read_to(r, "b"), 0)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node(w, r, 0), S_OK)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "node subtree", &out, b"<p:b xmlns:p=\"urn:p\">t</p:b>")?;
        reader_at(c, r, NODE_ELEMENT, "e", false)?;
        release(w);
        release(r);
    }
    // A node that holds nothing: the comment before the root.
    {
        let mut st = Stream::new(COPY_DOC);
        let r = reader_over(c, &mut st)?;
        c.hr(read_one(r), S_OK)?;
        c.hr(read_one(r), S_OK)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node(w, r, 0), S_OK)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "node comment", &out, b"<!--c-->")?;
        reader_at(c, r, NODE_ELEMENT, "r", false)?;
        release(w);
        release(r);
    }
    // An element with nothing inside it, and then the processing
    // instruction after it, copied without moving the reader.
    {
        let mut st = Stream::new(COPY_DOC);
        let r = reader_over(c, &mut st)?;
        c.ok(read_to(r, "e"), 0)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node(w, r, 0), S_OK)?;
        c.hr(write_node_shallow(w, r, 0), S_OK)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "node empty", &out, b"<e /><?pi v?>")?;
        reader_at(c, r, NODE_PI, "pi", false)?;
        release(w);
        release(r);
    }
    // A shallow copy leaves the element open: what the writer writes
    // next is inside it.
    {
        let mut st = Stream::new(COPY_DOC);
        let r = reader_over(c, &mut st)?;
        c.ok(read_to(r, "r"), 0)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node_shallow(w, r, 0), S_OK)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "shallow open", &out, b"<r a=\"1\" xmlns:p=\"urn:p\"")?;
        reader_at(c, r, NODE_ELEMENT, "r", false)?;
        c.hr(string(w, Some("z")), S_OK)?;
        c.hr(end_element(w), S_OK)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "shallow closed", &out, b"<r a=\"1\" xmlns:p=\"urn:p\">z</r>")?;
        release(w);
        release(r);
    }
    // No node to copy, and a reader that has read everything.
    {
        let mut st = Stream::new(COPY_DOC);
        let r = reader_over(c, &mut st)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node_shallow(w, r, 0), S_OK)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "shallow nothing", &out, b"")?;
        reader_at(c, r, 0, "", false)?;
        release(w);
        release(r);
    }
    {
        let mut st = Stream::new(COPY_DOC);
        let r = reader_over(c, &mut st)?;
        for _ in 0..24 {
            if read_one(r) != S_OK {
                break;
            }
        }
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node(w, r, 0), S_FALSE)?;
        c.hr(write_node_shallow(w, r, 0), S_FALSE)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "eof", &out, b"")?;
        reader_at(c, r, 0, "", true)?;
        release(w);
        release(r);
    }
    // The attributes of the element the reader is on, into an element
    // of the writer's own, and what they answer where the reader is on
    // something that has none.
    {
        let mut st = Stream::new(COPY_DOC);
        let r = reader_over(c, &mut st)?;
        c.ok(read_to(r, "r"), 0)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(start_element(w, None, Some("x"), None), S_OK)?;
        c.hr(write_attributes(w, r, 0), S_OK)?;
        c.hr(end_element(w), S_OK)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "attributes", &out, b"<x a=\"1\" xmlns:p=\"urn:p\" />")?;
        reader_at(c, r, NODE_ELEMENT, "r", false)?;
        release(w);
        release(r);
    }
    {
        let mut st = Stream::new(COPY_DOC);
        let r = reader_over(c, &mut st)?;
        c.ok(read_to(r, "b"), 0)?;
        c.hr(read_one(r), S_OK)?;
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(start_element(w, None, Some("x"), None), S_OK)?;
        c.hr(write_attributes(w, r, 0), E_UNEXPECTED)?;
        c.hr(flush(w), S_OK)?;
        doc(c, "attributes of text", &out, b"<x")?;
        c.eq(node_type(r) as u64, NODE_TEXT as u64)?;
        release(w);
        release(r);
    }
    // A writer with no output: every call that would write is
    // E_UNEXPECTED, and the one with nothing to write is S_OK.
    {
        let mut st = Stream::new(COPY_DOC);
        let r = reader_over(c, &mut st)?;
        let w = writer(c)?;
        c.hr(write_node(w, r, 0), E_UNEXPECTED)?;
        c.hr(write_node_shallow(w, r, 0), S_OK)?;
        c.hr(write_attributes(w, r, 0), E_UNEXPECTED)?;
        release(w);
        release(r);
    }
    // A reader that is not there at all.
    {
        let mut out = Out::new();
        let w = writing(c, &[], &mut out)?;
        c.hr(write_node(w, null_mut(), 0), E_INVALIDARG)?;
        c.hr(write_node_shallow(w, null_mut(), 0), E_INVALIDARG)?;
        c.hr(write_attributes(w, null_mut(), 0), E_INVALIDARG)?;
        doc(c, "no reader", &out, b"")?;
        release(w);
    }
    Ok(())
}

pub fn check(c: &mut Checks) -> Result<(), u32> {
    object(c)?;
    multi_language(c)?;
    document(c)?;
    indent(c)?;
    escapes(c)?;
    declaration(c)?;
    names(c)?;
    attributes(c)?;
    qualified(c)?;
    levels(c)?;
    doctype(c)?;
    entities(c)?;
    poison(c)?;
    outputs(c)?;
    output_object(c)?;
    output_declaration(c)?;
    output_marks(c)?;
    output_limits(c)?;
    output_unknown(c)?;
    output_sharing(c)?;
    release_flushes(c)?;
    long(c)?;
    declaration_order(c)?;
    round_trip(c)?;
    copy(c)?;
    more(c)
}
