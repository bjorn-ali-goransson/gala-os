//! XmlLite's reader (xmllite.dll's `CreateXmlReader` and `IXmlReader`),
//! as Windows answers it. Word delay-loads `CreateXmlReader` and ends on
//! 0xc06d007f without it (ROADMAP OF), so this is the shape gala's
//! xmllite.dll has to have. The writer is the other half of the same
//! DLL, and of the same stop: its cases are in [`writer`].
//!
//! The input is this program's own `IStream` over a byte buffer, and
//! every method but QueryInterface, AddRef, Release and Read answers
//! E_NOTIMPL: what the reader asks of a stream is then a result of the
//! run (the `stream` line) and not a guess, which is what gala's reader
//! may call in turn. The IIDs the reader asks the stream for are on the
//! same line.
//!
//! What the program asserts, measured on real Windows (the `node` lines
//! are the whole transcript, printed whether or not the checks hold):
//! - `CreateXmlReader(IID_IXmlReader)` gives a reader with no input:
//!   its node type is None, it is not at end of file, and its ReadState
//!   is Initial; ConformanceLevel is Document and DtdProcessing
//!   Prohibit;
//! - `SetInput` of a stream, then `Read` node by node to the end: the
//!   node type, depth, line and position, whether the element is empty,
//!   how many attributes it has, and its qualified name, prefix, local
//!   name, namespace URI and value -- for an XML declaration, white
//!   space, a comment, elements in a default and in a prefixed
//!   namespace, text, CDATA, a processing instruction and end tags;
//! - past the root: `Read` is S_FALSE with node type None, IsEOF is
//!   true and ReadState is EndOfFile;
//! - the root's attributes through MoveToFirstAttribute,
//!   MoveToNextAttribute and MoveToElement, with the namespace
//!   declarations among them, and MoveToAttributeByName by local name
//!   and namespace;
//! - every way a document can be refused: the code the `Read` that
//!   meets it answers, how many Reads it takes to get there and that
//!   the reader is then in the Error read state. The codes are
//!   Windows', and so are the counts but for the one row that says why
//!   (`Bad::win`);
//! - where every attribute is -- its own line and the column its own
//!   name starts at, over a start tag written across four lines -- and
//!   what GetBaseUri answers (`places`);
//! - a value read a few UTF-16 units at a time, and how GetValue and
//!   ReadValueChunk share one value between them (`chunks`);
//! - what the reader does with a document type declaration, which is
//!   the one place the two systems part company: each is checked
//!   against what it then does (`dtd`).
//!
//! Prints `xmllite_test: ok (N checks)`, or `xmllite_test: check N got
//! X (line L)` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null_mut;

use ntrt as _;

const NAME: &str = "xmllite_test";

/// Every check records its mismatch and goes on, so one run on Windows
/// reports every answer that differs from the table below. The committed
/// program stops at the first (the transcript is printed either way).
const MEASURE: bool = false;

type Handle = usize;
type HResult = i32;
type Guid = [u8; 16];
type Obj = *mut c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, overlapped: usize) -> i32;
    fn ExitProcess(code: u32) -> !;
}

#[link(name = "xmllite", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateXmlReader(iid: *const Guid, out: *mut Obj, malloc: Obj) -> HResult;
}

const S_OK: HResult = 0;
const S_FALSE: HResult = 1;
const E_NOTIMPL: HResult = 0x8000_4001u32 as HResult;
const E_NOINTERFACE: HResult = 0x8000_4002u32 as HResult;
const E_INVALIDARG: HResult = 0x8007_0057u32 as HResult;

/// `IXmlReader` (xmllite.idl, uuid 7279FC81-709D-4095-B63D-69FE4B0D9030).
const IID_IXML_READER: Guid = [
    0x81, 0xfc, 0x79, 0x72, 0x9d, 0x70, 0x95, 0x40, 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30,
];
/// `IUnknown` (00000000-0000-0000-C000-000000000046).
const IID_IUNKNOWN: Guid = [0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
/// `ISequentialStream` (0c733a30-2a1c-11ce-ade5-00aa0044773d).
const IID_ISEQUENTIAL_STREAM: Guid = [
    0x30, 0x3a, 0x73, 0x0c, 0x1c, 0x2a, 0xce, 0x11, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d,
];
/// `IStream` (0000000c-0000-0000-C000-000000000046).
const IID_ISTREAM: Guid = [0x0c, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];

// IXmlReader's vtable, in the order of xmllite.idl.
const SET_INPUT: usize = 3;
const GET_PROPERTY: usize = 4;
const SET_PROPERTY: usize = 5;
const READ: usize = 6;
const GET_NODE_TYPE: usize = 7;
const MOVE_TO_FIRST_ATTRIBUTE: usize = 8;
const MOVE_TO_NEXT_ATTRIBUTE: usize = 9;
const MOVE_TO_ATTRIBUTE_BY_NAME: usize = 10;
const MOVE_TO_ELEMENT: usize = 11;
const GET_QUALIFIED_NAME: usize = 12;
const GET_NAMESPACE_URI: usize = 13;
const GET_LOCAL_NAME: usize = 14;
const GET_PREFIX: usize = 15;
const GET_VALUE: usize = 16;
const GET_BASE_URI: usize = 18;
const IS_DEFAULT: usize = 19;
const IS_EMPTY_ELEMENT: usize = 20;
const GET_LINE_NUMBER: usize = 21;
const GET_LINE_POSITION: usize = 22;
const GET_ATTRIBUTE_COUNT: usize = 23;
const GET_DEPTH: usize = 24;
const IS_EOF: usize = 25;
const RELEASE: usize = 2;

// XmlNodeType.
const NODE_NONE: u32 = 0;
const NODE_ELEMENT: u32 = 1;
const NODE_TEXT: u32 = 3;
const NODE_CDATA: u32 = 4;
const NODE_PI: u32 = 7;
const NODE_COMMENT: u32 = 8;
const NODE_WHITESPACE: u32 = 13;
const NODE_END_ELEMENT: u32 = 15;
const NODE_XML_DECLARATION: u32 = 17;

// XmlReaderProperty.
const PROP_CONFORMANCE_LEVEL: u32 = 1;
const PROP_DTD_PROCESSING: u32 = 4;
const PROP_READ_STATE: u32 = 5;

// XmlReadState.
const READ_STATE_INITIAL: isize = 0;
const READ_STATE_INTERACTIVE: isize = 1;
const READ_STATE_ERROR: isize = 2;
const READ_STATE_END_OF_FILE: isize = 3;
const READ_STATE_CLOSED: isize = 4;

// The errors XmlLite answers a Read with, named as the XmlError enum
// of the Windows SDK's xmllite.h names them (where it gives a base and
// counts up from it). Each is measured below on a document that
// provokes it.
const MX_E_INPUTEND: HResult = 0xc00c_ee01u32 as HResult;
const WC_E_WHITESPACE: HResult = 0xc00c_ee21u32 as HResult;
const WC_E_SEMICOLON: HResult = 0xc00c_ee22u32 as HResult;
const WC_E_QUOTE: HResult = 0xc00c_ee24u32 as HResult;
const WC_E_EQUAL: HResult = 0xc00c_ee25u32 as HResult;
const WC_E_LESSTHAN: HResult = 0xc00c_ee26u32 as HResult;
const WC_E_SYNTAX: HResult = 0xc00c_ee2du32 as HResult;
const WC_E_CDSECT: HResult = 0xc00c_ee2eu32 as HResult;
const WC_E_COMMENT: HResult = 0xc00c_ee2fu32 as HResult;
const WC_E_ROOTELEMENT: HResult = 0xc00c_ee3au32 as HResult;
const WC_E_ELEMENTMATCH: HResult = 0xc00c_ee3bu32 as HResult;
const WC_E_UNIQUEATTRIBUTE: HResult = 0xc00c_ee3cu32 as HResult;
const WC_E_TEXTXMLDECL: HResult = 0xc00c_ee3du32 as HResult;
const WC_E_UNDECLAREDENTITY: HResult = 0xc00c_ee47u32 as HResult;
const WC_E_PI: HResult = 0xc00c_ee4au32 as HResult;
const WC_E_DTDPROHIBITED: HResult = 0xc00c_ee4fu32 as HResult;
const NC_E_QNAMECHARACTER: HResult = 0xc00c_ee61u32 as HResult;
const NC_E_UNDECLAREDPREFIX: HResult = 0xc00c_ee65u32 as HResult;
const NC_E_EMPTYURI: HResult = 0xc00c_ee66u32 as HResult;

/// A document that is not well formed, the error the Read that meets it
/// answers, and how many Reads it takes to get there (the failing one
/// counted). A reader that has failed stays in the Error read state, and
/// setting its input again starts it over.
struct Bad {
    doc: &'static [u8],
    hr: HResult,
    /// The Reads gala's reader takes to reach the error.
    reads: u32,
    /// The Reads Windows' reader takes, the same in every row but the
    /// one that says why: there Windows hands out a node made of text
    /// the document ends in the middle of, where gala's reader refuses
    /// it. Both answer the same error, one Read apart.
    win: u32,
    /// What is wrong with it, for the line this prints.
    what: &'static str,
}

const fn b(doc: &'static [u8], hr: HResult, reads: u32, what: &'static str) -> Bad {
    Bad { doc, hr, reads, win: reads, what }
}

/// As [`b`], where the two readers take a different number of Reads.
const fn bw(doc: &'static [u8], hr: HResult, reads: u32, win: u32, what: &'static str) -> Bad {
    Bad { doc, hr, reads, win, what }
}

/// The documents, each refused for a different reason, so that the code
/// gala's own reader must answer with is Windows' and not a guess. The
/// conformance level is Document and DTDs are prohibited, both the
/// defaults.
const BADS: &[Bad] = &[
    b(b"<a><b></a>", WC_E_ELEMENTMATCH, 3, "an end tag that does not close the open element"),
    b(b"</a>", NC_E_QNAMECHARACTER, 1, "an end tag with no start tag"),
    b(b"<a/><b/>", WC_E_ROOTELEMENT, 2, "a second root element"),
    b(b"text<a/>", WC_E_SYNTAX, 1, "text before the root element"),
    b(b"<a/>text", WC_E_SYNTAX, 2, "text after the root element"),
    b(b"<a/>\0", WC_E_SYNTAX, 2, "a NUL after the root element"),
    b(b"<a/>\0\0\0\0\0\0\0\0", WC_E_SYNTAX, 2, "the NULs a buffer read to its capacity ends in"),
    b(b"<a/>  \0", WC_E_SYNTAX, 2, "white space after the root element and then a NUL"),
    b(b"<a/>  junk", WC_E_SYNTAX, 2, "white space after the root element and then text"),
    b(b"<!DOCTYPE a><a/>", WC_E_DTDPROHIBITED, 1, "a document type declaration"),
    b(b"<a>", MX_E_INPUTEND, 2, "the text ends inside an element"),
    b(b"<a", NC_E_QNAMECHARACTER, 1, "the text ends inside a start tag"),
    b(b"<", MX_E_INPUTEND, 1, "the text ends after a '<'"),
    b(b"<!", MX_E_INPUTEND, 1, "the text ends inside unnamed markup"),
    b(b"<a b='1'c='2'/>", WC_E_WHITESPACE, 1, "no white space between two attributes"),
    b(b"<a>&e;</a>", WC_E_UNDECLAREDENTITY, 2, "an entity no DTD declares"),
    b(b"<a b='<'/>", WC_E_LESSTHAN, 1, "'<' in an attribute value"),
    b(b"<a x='1' x='2'/>", WC_E_UNIQUEATTRIBUTE, 1, "an attribute given twice"),
    b(b"<p:a/>", NC_E_UNDECLAREDPREFIX, 1, "a prefix nothing declares"),
    b(b"<a><!FOO></a>", WC_E_SYNTAX, 2, "a markup declaration in content"),
    b(b"<a b=1/>", WC_E_QUOTE, 1, "an attribute value that is not quoted"),
    b(
        b"<?xml version=\"1.0\"?><?xml version=\"1.0\"?>",
        WC_E_TEXTXMLDECL,
        2,
        "a second declaration",
    ),
    b(b"<a b/>", WC_E_EQUAL, 1, "no '=' after an attribute's name"),
    b(b"<a>&e</a>", WC_E_SEMICOLON, 2, "a reference with no ';'"),
    b(b"<a>&#xZZ;</a>", WC_E_SEMICOLON, 2, "a character reference that is not a number"),
    b(b"<!--x", WC_E_COMMENT, 1, "a comment that is not closed"),
    // Windows hands out the text of a section the document ends inside
    // as a CDATA node (measured: type 4) and answers the error at the
    // Read after it; gala's reader refuses a section it finds no end of,
    // so its error comes one Read earlier. Both answer WC_E_CDSECT and
    // both end in the Error read state.
    bw(b"<a><![CDATA[x</a>", WC_E_CDSECT, 2, 3, "a CDATA section that is not closed"),
    b(b"<?pi x", WC_E_PI, 1, "a processing instruction that is not closed"),
    b(b"<a xmlns:p=\"\"/>", NC_E_EMPTYURI, 1, "a prefix declared as the empty URI"),
    b(b"<?pi,x?><a/>", WC_E_PI, 1, "no white space after a processing instruction's target"),
];

/// Calls slot `slot` of `obj`'s vtable as `$ty`.
macro_rules! call {
    ($obj:expr, $slot:expr, fn($($t:ty),*) $(-> $r:ty)?, $($arg:expr),*) => {{
        let obj: Obj = $obj;
        // SAFETY: a live COM object whose vtable has this slot with this
        // signature (xmllite.idl).
        unsafe {
            let vtable = *(obj as *const *const usize);
            let f: extern "system" fn(Obj $(, $t)*) $(-> $r)? =
                core::mem::transmute(*vtable.add($slot));
            f(obj $(, $arg)*)
        }
    }};
}

struct Line {
    buf: [u8; 512],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 512], n: 0 }
    }

    fn s(mut self, s: &[u8]) -> Self {
        for &b in s {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
        self
    }

    fn dec(self, v: u64) -> Self {
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut v = v;
        loop {
            i -= 1;
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.s(&d[i..])
    }

    fn hex(self, v: u64) -> Self {
        let mut d = [0u8; 10];
        d[0] = b'0';
        d[1] = b'x';
        for i in 0..8 {
            d[2 + i] = b"0123456789abcdef"[((v >> (28 - 4 * i)) & 0xf) as usize];
        }
        self.s(&d)
    }

    /// A NUL-terminated wide string, a null pointer as `<null>`: what the
    /// reader answered, to read in the transcript. White space is escaped
    /// (a node's value holds it, and a line end would end the line) and
    /// anything else that is not printable ASCII is `?`.
    fn ws(mut self, p: *const u16) -> Self {
        if p.is_null() {
            return self.s(b"<null>");
        }
        let mut i = 0;
        loop {
            // SAFETY: a NUL-terminated string from the reader, read up to
            // its NUL.
            let u = unsafe { *p.add(i) };
            if u == 0 {
                break;
            }
            self = match u {
                0x0a => self.s(b"\\n"),
                0x0d => self.s(b"\\r"),
                0x09 => self.s(b"\\t"),
                0x20..=0x7e => self.s(&[u as u8]),
                _ => self.s(b"?"),
            };
            i += 1;
        }
        self
    }

    /// Bytes as they were written, with white space escaped (a line
    /// end would end the line) and anything else that is not printable
    /// ASCII as `\xNN`: what a writer left on its stream, to read in
    /// the transcript.
    fn esc(mut self, bytes: &[u8]) -> Self {
        for &b in bytes {
            self = match b {
                b'\n' => self.s(b"\\n"),
                b'\r' => self.s(b"\\r"),
                b'\t' => self.s(b"\\t"),
                0x20..=0x7e => self.s(&[b]),
                _ => {
                    let d = b"0123456789abcdef";
                    self.s(&[b'\\', b'x', d[(b >> 4) as usize], d[(b & 0xf) as usize]])
                }
            };
        }
        self
    }

    /// A GUID as its 16 bytes: an IID the reader asked for, which is
    /// data for the record and not matched against a name here.
    fn guid(mut self, g: &Guid) -> Self {
        for (i, b) in g.iter().enumerate() {
            if i > 0 {
                self = self.s(b"-");
            }
            self = self.s(&[
                b"0123456789abcdef"[usize::from(b >> 4)],
                b"0123456789abcdef"[usize::from(b & 0xf)],
            ]);
        }
        self
    }

    fn print(self) {
        let mut written = 0;
        // SAFETY: our buffer; the standard output handle.
        unsafe {
            WriteFile(
                GetStdHandle(-11i32 as u32),
                self.buf.as_ptr(),
                self.n as u32,
                &mut written,
                0,
            )
        };
    }
}

/// The check counter and the first check that was wrong (0 when none).
struct Checks(u32, u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        Line::new()
            .s(NAME.as_bytes())
            .s(b": check ")
            .dec(u64::from(self.0))
            .s(b" got ")
            .hex(got)
            .s(b" (line ")
            .dec(u64::from(core::panic::Location::caller().line()))
            .s(if MEASURE { b", continuing)\r\n" } else { b")\r\n" })
            .print();
        if self.1 == 0 {
            self.1 = self.0;
        }
        if MEASURE { Ok(()) } else { Err(self.0) }
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    #[track_caller]
    fn hr(&mut self, got: HResult, want: HResult) -> Result<(), u32> {
        self.ok(got == want, got as u32 as u64)
    }

    /// A string the reader answered, with the length it answered beside
    /// it: both are checked, since a caller may read either.
    #[track_caller]
    fn text(&mut self, got: *const u16, len: u32, want: &str) -> Result<(), u32> {
        let same = wstr_is(got, want) && len as usize == want.chars().count();
        self.ok(same, u64::from(len))
    }
}

/// Whether a NUL-terminated wide string holds `want` (ASCII); a null
/// pointer counts as empty, which is how the reader may answer for a
/// name or namespace a node has not got.
fn wstr_is(p: *const u16, want: &str) -> bool {
    if p.is_null() {
        return want.is_empty();
    }
    let mut i = 0;
    for c in want.chars() {
        // SAFETY: a NUL-terminated string, read up to its NUL.
        if unsafe { *p.add(i) } != c as u16 {
            return false;
        }
        i += 1;
    }
    // SAFETY: as above.
    unsafe { *p.add(i) == 0 }
}

/// A fixed wide buffer for a name passed to the reader.
struct Wide([u16; 64]);

impl Wide {
    fn new(s: &str) -> Self {
        let mut a = [0u16; 64];
        for (slot, u) in a.iter_mut().zip(s.encode_utf16()) {
            *slot = u;
        }
        Self(a)
    }

    fn ptr(&self) -> *const u16 {
        self.0.as_ptr()
    }
}

// ---------------------------------------------------------------------
// The input: our own IStream over a byte buffer.
// ---------------------------------------------------------------------

/// Which of `IStream`'s methods the reader called, one bit per vtable
/// slot, and which IIDs it asked for.
mod used {
    pub const UNKNOWN_IID: u32 = 1 << 16;
    pub const SEQUENTIAL_IID: u32 = 1 << 17;
    pub const STREAM_IID: u32 = 1 << 18;
}

#[repr(C)]
struct StreamVtable {
    query: extern "system" fn(Obj, *const Guid, *mut Obj) -> HResult,
    add_ref: extern "system" fn(Obj) -> u32,
    release: extern "system" fn(Obj) -> u32,
    read: extern "system" fn(Obj, *mut u8, u32, *mut u32) -> HResult,
    write: extern "system" fn(Obj, *const u8, u32, *mut u32) -> HResult,
    seek: extern "system" fn(Obj, i64, u32, *mut u64) -> HResult,
    set_size: extern "system" fn(Obj, u64) -> HResult,
    copy_to: extern "system" fn(Obj, Obj, u64, *mut u64, *mut u64) -> HResult,
    commit: extern "system" fn(Obj, u32) -> HResult,
    revert: extern "system" fn(Obj) -> HResult,
    lock: extern "system" fn(Obj, u64, u64, u32) -> HResult,
    unlock: extern "system" fn(Obj, u64, u64, u32) -> HResult,
    stat: extern "system" fn(Obj, *mut u8, u32) -> HResult,
    clone: extern "system" fn(Obj, *mut Obj) -> HResult,
}

/// A read-only stream over `bytes`, which records what was asked of it.
#[repr(C)]
struct Stream {
    vtable: *const StreamVtable,
    bytes: &'static [u8],
    pos: usize,
    refs: u32,
    used: u32,
    reads: u32,
    /// The first IID the reader asked for that is not IUnknown,
    /// ISequentialStream or IStream, for the record.
    unknown: Guid,
}

/// `this` as our stream: it records the slot and is the only object
/// whose vtable is ours.
///
/// # Safety
/// `this` is a pointer to a live [`Stream`] (we handed it to the reader).
unsafe fn mark(this: Obj, slot: u32) -> &'static mut Stream {
    // SAFETY: the caller guarantees a live Stream, and the program is
    // single-threaded.
    let s = unsafe { &mut *(this as *mut Stream) };
    s.used |= 1 << slot;
    s
}

extern "system" fn st_query(this: Obj, iid: *const Guid, out: *mut Obj) -> HResult {
    // SAFETY: the reader calls this on the object we handed it.
    let s = unsafe { mark(this, 0) };
    // SAFETY: an IID from the caller.
    let iid = unsafe { &*iid };
    let known = *iid == IID_IUNKNOWN
        || (*iid == IID_ISEQUENTIAL_STREAM && {
            s.used |= used::SEQUENTIAL_IID;
            true
        })
        || (*iid == IID_ISTREAM && {
            s.used |= used::STREAM_IID;
            true
        });
    if !known {
        if s.used & used::UNKNOWN_IID == 0 {
            s.unknown = *iid;
        }
        s.used |= used::UNKNOWN_IID;
        // SAFETY: an out pointer from the caller.
        unsafe { *out = null_mut() };
        return E_NOINTERFACE;
    }
    s.refs += 1;
    // SAFETY: as above.
    unsafe { *out = this };
    S_OK
}

extern "system" fn st_add_ref(this: Obj) -> u32 {
    // SAFETY: see `st_query`.
    let s = unsafe { mark(this, 1) };
    s.refs += 1;
    s.refs
}

extern "system" fn st_release(this: Obj) -> u32 {
    // SAFETY: see `st_query`. The object is on `run`'s stack and outlives
    // the reader, so the last release frees nothing.
    let s = unsafe { mark(this, 2) };
    s.refs = s.refs.saturating_sub(1);
    s.refs
}

extern "system" fn st_read(this: Obj, buf: *mut u8, len: u32, read: *mut u32) -> HResult {
    // SAFETY: see `st_query`.
    let s = unsafe { mark(this, 3) };
    s.reads += 1;
    let n = (s.bytes.len() - s.pos).min(len as usize);
    for i in 0..n {
        // SAFETY: a buffer of at least `len` bytes from the caller.
        unsafe { *buf.add(i) = s.bytes[s.pos + i] };
    }
    s.pos += n;
    if !read.is_null() {
        // SAFETY: an out pointer from the caller.
        unsafe { *read = n as u32 };
    }
    S_OK
}

/// Every other method: E_NOTIMPL, so what the reader needs of a stream
/// is what the run shows it used.
macro_rules! notimpl {
    ($name:ident, $slot:expr, fn($($t:ty),*)) => {
        extern "system" fn $name(this: Obj $(, _: $t)*) -> HResult {
            // SAFETY: see `st_query`.
            unsafe { mark(this, $slot) };
            E_NOTIMPL
        }
    };
}

notimpl!(st_write, 4, fn(*const u8, u32, *mut u32));
notimpl!(st_seek, 5, fn(i64, u32, *mut u64));
notimpl!(st_set_size, 6, fn(u64));
notimpl!(st_copy_to, 7, fn(Obj, u64, *mut u64, *mut u64));
notimpl!(st_commit, 8, fn(u32));
notimpl!(st_revert, 9, fn());
notimpl!(st_lock, 10, fn(u64, u64, u32));
notimpl!(st_unlock, 11, fn(u64, u64, u32));
notimpl!(st_stat, 12, fn(*mut u8, u32));
notimpl!(st_clone, 13, fn(*mut Obj));

static STREAM_VTABLE: StreamVtable = StreamVtable {
    query: st_query,
    add_ref: st_add_ref,
    release: st_release,
    read: st_read,
    write: st_write,
    seek: st_seek,
    set_size: st_set_size,
    copy_to: st_copy_to,
    commit: st_commit,
    revert: st_revert,
    lock: st_lock,
    unlock: st_unlock,
    stat: st_stat,
    clone: st_clone,
};

impl Stream {
    fn new(bytes: &'static [u8]) -> Self {
        Self { vtable: &STREAM_VTABLE, bytes, pos: 0, refs: 1, used: 0, reads: 0, unknown: [0; 16] }
    }

    fn obj(&mut self) -> Obj {
        self as *mut Stream as Obj
    }
}

// ---------------------------------------------------------------------
// The document and the nodes it should give.
// ---------------------------------------------------------------------

/// The document, with a declaration, a comment, a default and a prefixed
/// namespace, attributes in both, text, an empty element, CDATA and a
/// processing instruction. Line ends are `\n`, and one element is
/// indented, so that a white-space node holding more than a line end is
/// read too.
///
/// It is one literal line because a `\` at the end of a Rust string
/// literal eats the line end *and* the next line's indentation, which
/// would quietly take the white space out of the document under test.
const DOC: &[u8] = b"<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!--c-->\n<r xmlns=\"urn:d\" xmlns:a=\"urn:a\" k=\"v\" a:j=\"w\">\n  <a:p>text</a:p>\n<e/>\n<![CDATA[<raw>]]>\n<?pi data?>\n</r>\n";

/// One node of [`DOC`], as the reader answers for it.
struct Node {
    ty: u32,
    depth: u32,
    line: u32,
    pos: u32,
    empty: bool,
    attrs: u32,
    qname: &'static str,
    prefix: &'static str,
    local: &'static str,
    ns: &'static str,
    value: &'static str,
}

// One argument per column of the table below, which is the point of it.
#[allow(clippy::too_many_arguments)]
const fn n(
    ty: u32,
    depth: u32,
    line: u32,
    pos: u32,
    empty: bool,
    attrs: u32,
    qname: &'static str,
    prefix: &'static str,
    local: &'static str,
    ns: &'static str,
    value: &'static str,
) -> Node {
    Node { ty, depth, line, pos, empty, attrs, qname, prefix, local, ns, value }
}

/// [`DOC`]'s nodes in document order, as Windows answers for them.
///
/// The position is 1 at the start of a line and counts characters, and
/// what it points at depends on the node: the name of an element, an end
/// tag, a processing instruction or the declaration; the first character
/// of a comment's or a CDATA section's content, past its `<!--` or
/// `<![CDATA[`; and the start of a run of text or white space.
///
/// An end tag's depth is one more than its start tag's -- the depth of
/// the content it closes, not of the element -- and an empty element is
/// one node with no end tag of its own, where gala's own reader
/// (`gala_xml`'s [`Scan`](gala_xml::Scan)) hands out both.
const NODES: &[Node] = &[
    n(NODE_XML_DECLARATION, 0, 1, 3, false, 2, "xml", "", "xml", "", ""),
    n(NODE_WHITESPACE, 0, 1, 39, false, 0, "", "", "", "", "\n"),
    n(NODE_COMMENT, 0, 2, 5, false, 0, "", "", "", "", "c"),
    n(NODE_WHITESPACE, 0, 2, 9, false, 0, "", "", "", "", "\n"),
    n(NODE_ELEMENT, 0, 3, 2, false, 4, "r", "", "r", "urn:d", ""),
    n(NODE_WHITESPACE, 1, 3, 48, false, 0, "", "", "", "", "\n  "),
    n(NODE_ELEMENT, 1, 4, 4, false, 0, "a:p", "a", "p", "urn:a", ""),
    n(NODE_TEXT, 2, 4, 8, false, 0, "", "", "", "", "text"),
    n(NODE_END_ELEMENT, 2, 4, 14, false, 0, "a:p", "a", "p", "urn:a", ""),
    n(NODE_WHITESPACE, 1, 4, 18, false, 0, "", "", "", "", "\n"),
    n(NODE_ELEMENT, 1, 5, 2, true, 0, "e", "", "e", "urn:d", ""),
    n(NODE_WHITESPACE, 1, 5, 5, false, 0, "", "", "", "", "\n"),
    n(NODE_CDATA, 1, 6, 10, false, 0, "", "", "", "", "<raw>"),
    n(NODE_WHITESPACE, 1, 6, 18, false, 0, "", "", "", "", "\n"),
    n(NODE_PI, 1, 7, 3, false, 0, "pi", "", "pi", "", "data"),
    n(NODE_WHITESPACE, 1, 7, 12, false, 0, "", "", "", "", "\n"),
    n(NODE_END_ELEMENT, 1, 8, 3, false, 0, "r", "", "r", "urn:d", ""),
    n(NODE_WHITESPACE, 0, 8, 5, false, 0, "", "", "", "", "\n"),
];

/// The root's attributes, in the order MoveToNextAttribute gives them:
/// the namespace declarations among them, as the reader has them.
struct Attr {
    qname: &'static str,
    prefix: &'static str,
    local: &'static str,
    ns: &'static str,
    value: &'static str,
}

const ATTRS: &[Attr] = &[
    Attr {
        qname: "xmlns",
        prefix: "",
        local: "xmlns",
        ns: "http://www.w3.org/2000/xmlns/",
        value: "urn:d",
    },
    Attr {
        qname: "xmlns:a",
        prefix: "xmlns",
        local: "a",
        ns: "http://www.w3.org/2000/xmlns/",
        value: "urn:a",
    },
    Attr { qname: "k", prefix: "", local: "k", ns: "", value: "v" },
    Attr { qname: "a:j", prefix: "a", local: "j", ns: "urn:a", value: "w" },
];

// ---------------------------------------------------------------------
// The reader's getters.
// ---------------------------------------------------------------------

type Getter = extern "system" fn(Obj, *mut *const u16, *mut u32) -> HResult;

/// One of the reader's string getters: the string and its length.
fn string(reader: Obj, slot: usize) -> (HResult, *const u16, u32) {
    let mut p: *const u16 = null_mut();
    let mut len = 0xdead_beefu32;
    let obj = reader;
    // SAFETY: a live reader whose vtable has this getter at this slot
    // (xmllite.idl).
    let hr = unsafe {
        let vtable = *(obj as *const *const usize);
        let f: Getter = core::mem::transmute(*vtable.add(slot));
        f(obj, &mut p, &mut len)
    };
    (hr, p, len)
}

fn u32_at(reader: Obj, slot: usize) -> (HResult, u32) {
    let mut v = 0xdead_beefu32;
    let hr = call!(reader, slot, fn(*mut u32) -> HResult, &mut v);
    (hr, v)
}

fn property(reader: Obj, which: u32) -> (HResult, isize) {
    let mut v: isize = -1;
    let hr = call!(reader, GET_PROPERTY, fn(u32, *mut isize) -> HResult, which, &mut v);
    (hr, v)
}

fn flag(reader: Obj, slot: usize) -> bool {
    call!(reader, slot, fn() -> i32,) != 0
}

/// GetBaseUri, in whatever state the reader is in. A reader is handed a
/// stream and not a URI, so it never has a base URI to give -- and
/// Windows' reader says that with S_OK and an empty string, in every
/// state, never with a refusal. The difference is what a program reads:
/// a refusal that leaves the caller's pointer alone hands it whatever
/// its own stack held where a URI was meant to be, while an empty string
/// read to the NUL is an empty string. `string` seeds the length, so a
/// getter that wrote nothing is told from one that wrote 0.
fn base_uri(c: &mut Checks, reader: Obj, state: u64) -> Result<(), u32> {
    let (hr, p, len) = string(reader, GET_BASE_URI);
    c.hr(hr, S_OK)?;
    c.ok(!p.is_null(), state)?;
    c.eq(u64::from(len), 0)?;
    c.text(p, len, "")
}

/// The node the reader is on, as a `node` line: the transcript of a run,
/// printed whether or not the checks hold, since a reader that answers
/// one field differently is read here and not guessed at.
fn transcript(reader: Obj, i: usize) {
    let (_, qname, _) = string(reader, GET_QUALIFIED_NAME);
    let (_, prefix, _) = string(reader, GET_PREFIX);
    let (_, local, _) = string(reader, GET_LOCAL_NAME);
    let (_, ns, _) = string(reader, GET_NAMESPACE_URI);
    let (_, value, _) = string(reader, GET_VALUE);
    let (_, ty) = u32_at(reader, GET_NODE_TYPE);
    let (_, depth) = u32_at(reader, GET_DEPTH);
    let (_, line) = u32_at(reader, GET_LINE_NUMBER);
    let (_, pos) = u32_at(reader, GET_LINE_POSITION);
    let (_, attrs) = u32_at(reader, GET_ATTRIBUTE_COUNT);
    Line::new()
        .s(NAME.as_bytes())
        .s(b": node ")
        .dec(i as u64)
        .s(b" type=")
        .dec(u64::from(ty))
        .s(b" depth=")
        .dec(u64::from(depth))
        .s(b" line=")
        .dec(u64::from(line))
        .s(b" pos=")
        .dec(u64::from(pos))
        .s(b" empty=")
        .dec(u64::from(flag(reader, IS_EMPTY_ELEMENT)))
        .s(b" default=")
        .dec(u64::from(flag(reader, IS_DEFAULT)))
        .s(b" eof=")
        .dec(u64::from(flag(reader, IS_EOF)))
        .s(b" attrs=")
        .dec(u64::from(attrs))
        .s(b" qname=[")
        .ws(qname)
        .s(b"] prefix=[")
        .ws(prefix)
        .s(b"] local=[")
        .ws(local)
        .s(b"] ns=[")
        .ws(ns)
        .s(b"] value=[")
        .ws(value)
        .s(b"]\r\n")
        .print();
}

/// The node the reader is on against the row that describes it.
fn check_node(c: &mut Checks, reader: Obj, want: &Node) -> Result<(), u32> {
    let (hr, ty) = u32_at(reader, GET_NODE_TYPE);
    c.hr(hr, S_OK)?;
    c.eq(u64::from(ty), u64::from(want.ty))?;
    let (hr, depth) = u32_at(reader, GET_DEPTH);
    c.hr(hr, S_OK)?;
    c.eq(u64::from(depth), u64::from(want.depth))?;
    let (hr, line) = u32_at(reader, GET_LINE_NUMBER);
    c.hr(hr, S_OK)?;
    c.eq(u64::from(line), u64::from(want.line))?;
    let (hr, pos) = u32_at(reader, GET_LINE_POSITION);
    c.hr(hr, S_OK)?;
    c.eq(u64::from(pos), u64::from(want.pos))?;
    let (hr, attrs) = u32_at(reader, GET_ATTRIBUTE_COUNT);
    c.hr(hr, S_OK)?;
    c.eq(u64::from(attrs), u64::from(want.attrs))?;
    c.eq(u64::from(flag(reader, IS_EMPTY_ELEMENT)), u64::from(want.empty))?;
    c.ok(!flag(reader, IS_DEFAULT), 1)?;
    c.ok(!flag(reader, IS_EOF), 1)?;
    for (slot, want) in [
        (GET_QUALIFIED_NAME, want.qname),
        (GET_PREFIX, want.prefix),
        (GET_LOCAL_NAME, want.local),
        (GET_NAMESPACE_URI, want.ns),
        (GET_VALUE, want.value),
    ] {
        let (hr, p, len) = string(reader, slot);
        c.hr(hr, S_OK)?;
        c.text(p, len, want)?;
    }
    Ok(())
}

/// The root's attributes, through MoveToFirstAttribute and
/// MoveToNextAttribute, and back to the element.
fn attributes(c: &mut Checks, reader: Obj) -> Result<(), u32> {
    c.hr(call!(reader, MOVE_TO_FIRST_ATTRIBUTE, fn() -> HResult,), S_OK)?;
    for (i, want) in ATTRS.iter().enumerate() {
        if i > 0 {
            c.hr(call!(reader, MOVE_TO_NEXT_ATTRIBUTE, fn() -> HResult,), S_OK)?;
        }
        let (_, qname, _) = string(reader, GET_QUALIFIED_NAME);
        let (_, value, _) = string(reader, GET_VALUE);
        Line::new()
            .s(NAME.as_bytes())
            .s(b": attr ")
            .dec(i as u64)
            .s(b" qname=[")
            .ws(qname)
            .s(b"] value=[")
            .ws(value)
            .s(b"] default=")
            .dec(u64::from(flag(reader, IS_DEFAULT)))
            .s(b"\r\n")
            .print();
        for (slot, want) in [
            (GET_QUALIFIED_NAME, want.qname),
            (GET_PREFIX, want.prefix),
            (GET_LOCAL_NAME, want.local),
            (GET_NAMESPACE_URI, want.ns),
            (GET_VALUE, want.value),
        ] {
            let (hr, p, len) = string(reader, slot);
            c.hr(hr, S_OK)?;
            c.text(p, len, want)?;
        }
    }
    // Past the last one.
    c.hr(call!(reader, MOVE_TO_NEXT_ATTRIBUTE, fn() -> HResult,), S_FALSE)?;
    // By name: the one in a namespace by its local name and URI, the
    // plain one by its name alone.
    let (local, ns) = (Wide::new("j"), Wide::new("urn:a"));
    c.hr(
        call!(
            reader,
            MOVE_TO_ATTRIBUTE_BY_NAME,
            fn(*const u16, *const u16) -> HResult,
            local.ptr(),
            ns.ptr()
        ),
        S_OK,
    )?;
    let (hr, p, len) = string(reader, GET_VALUE);
    c.hr(hr, S_OK)?;
    c.text(p, len, "w")?;
    let k = Wide::new("k");
    c.hr(
        call!(
            reader,
            MOVE_TO_ATTRIBUTE_BY_NAME,
            fn(*const u16, *const u16) -> HResult,
            k.ptr(),
            null_mut()
        ),
        S_OK,
    )?;
    let (hr, p, len) = string(reader, GET_VALUE);
    c.hr(hr, S_OK)?;
    c.text(p, len, "v")?;
    let absent = Wide::new("nope");
    c.hr(
        call!(
            reader,
            MOVE_TO_ATTRIBUTE_BY_NAME,
            fn(*const u16, *const u16) -> HResult,
            absent.ptr(),
            null_mut()
        ),
        S_FALSE,
    )?;
    c.hr(call!(reader, MOVE_TO_ELEMENT, fn() -> HResult,), S_OK)?;
    let (_, ty) = u32_at(reader, GET_NODE_TYPE);
    c.eq(u64::from(ty), u64::from(NODE_ELEMENT))?;
    let (hr, p, len) = string(reader, GET_LOCAL_NAME);
    c.hr(hr, S_OK)?;
    c.text(p, len, "r")
}

mod props;
mod writer;

/// Returns how many checks held, which the `ok` line prints.
fn run() -> Result<u32, u32> {
    let mut c = Checks(0, 0);
    let mut reader: Obj = null_mut();
    // SAFETY: a plain call; the IID and the out pointer are ours.
    c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut reader, null_mut()) }, S_OK)?;
    c.ok(!reader.is_null(), 0)?;

    // With no input: nothing read, and the defaults. The node type is
    // None and GetNodeType says so with S_FALSE, and the read state is
    // Closed and not Initial -- a reader is Initial once it has an input
    // it has not read.
    let (hr, ty) = u32_at(reader, GET_NODE_TYPE);
    c.hr(hr, S_FALSE)?;
    c.eq(u64::from(ty), u64::from(NODE_NONE))?;
    c.ok(!flag(reader, IS_EOF), 1)?;
    let (hr, state) = property(reader, PROP_READ_STATE);
    c.hr(hr, S_OK)?;
    c.eq(state as u64, READ_STATE_CLOSED as u64)?;
    let (hr, level) = property(reader, PROP_CONFORMANCE_LEVEL);
    c.hr(hr, S_OK)?;
    c.eq(level as u64, 2)?;
    let (hr, dtd) = property(reader, PROP_DTD_PROCESSING);
    c.hr(hr, S_OK)?;
    c.eq(dtd as u64, 0)?;
    c.hr(call!(reader, SET_PROPERTY, fn(u32, isize) -> HResult, PROP_DTD_PROCESSING, 0), S_OK)?;
    base_uri(&mut c, reader, 0)?;

    // The document, node by node.
    let mut stream = Stream::new(DOC);
    c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, stream.obj()), S_OK)?;
    let (hr, state) = property(reader, PROP_READ_STATE);
    c.hr(hr, S_OK)?;
    c.eq(state as u64, READ_STATE_INITIAL as u64)?;
    base_uri(&mut c, reader, 1)?;
    for (i, want) in NODES.iter().enumerate() {
        let mut ty = 0xdead_beefu32;
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        transcript(reader, i);
        c.eq(u64::from(ty), u64::from(want.ty))?;
        check_node(&mut c, reader, want)?;
        if want.ty == NODE_ELEMENT && want.attrs > 0 {
            attributes(&mut c, reader)?;
        }
    }
    // On a node, the base URI is still the empty string.
    base_uri(&mut c, reader, 2)?;
    // Past the root.
    let mut ty = 0xdead_beefu32;
    c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_FALSE)?;
    c.eq(u64::from(ty), u64::from(NODE_NONE))?;
    c.ok(flag(reader, IS_EOF), 0)?;
    let (hr, state) = property(reader, PROP_READ_STATE);
    c.hr(hr, S_OK)?;
    c.eq(state as u64, READ_STATE_END_OF_FILE as u64)?;
    // Again: the same answer, and nothing read.
    c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_FALSE)?;
    c.eq(u64::from(ty), u64::from(NODE_NONE))?;
    // At the end of the file too -- and with either out-param left out:
    // a NULL length is no error (the string alone goes back), while a
    // NULL string is E_INVALIDARG and the length is not written.
    base_uri(&mut c, reader, 3)?;
    let mut p: *const u16 = null_mut();
    let hr =
        call!(reader, GET_BASE_URI, fn(*mut *const u16, *mut u32) -> HResult, &mut p, null_mut());
    c.hr(hr, S_OK)?;
    c.ok(!p.is_null(), 4)?;
    c.text(p, 0, "")?;
    let mut len = 0xdead_beefu32;
    let hr =
        call!(reader, GET_BASE_URI, fn(*mut *const u16, *mut u32) -> HResult, null_mut(), &mut len);
    c.hr(hr, E_INVALIDARG)?;
    c.eq(u64::from(len), 0xdead_beef)?;

    Line::new()
        .s(NAME.as_bytes())
        .s(b": stream used=")
        .hex(u64::from(stream.used))
        .s(b" reads=")
        .dec(u64::from(stream.reads))
        .s(b" refs=")
        .dec(u64::from(stream.refs))
        .s(b" left=")
        .dec((stream.bytes.len() - stream.pos) as u64)
        .s(b" unknown=")
        .guid(&stream.unknown)
        .s(b"\r\n")
        .print();
    // What the reader asks of a stream, measured: QueryInterface (for
    // IStream, and for one IID of its own that a stream may refuse) and
    // Read, which it calls until it is given nothing -- never AddRef or
    // Release, and never Seek. gala's reader needs no more of one, and a
    // program may hand it no more.
    c.eq(u64::from(stream.used & 0xffff), 0b1001)?;
    c.eq(u64::from(stream.reads), 2)?;
    c.ok(stream.used & used::STREAM_IID != 0, u64::from(stream.used))?;

    // What SetInput does to the stream: nothing at all. XmlLite asks the
    // input for an IID of its own and then for IStream, keeps that
    // reference, and reads not a byte until a read needs one -- so a
    // program that sets an input and reads nothing gets its stream back
    // where it left it. Word's package layer counts on exactly that: it
    // hands a part over, asks the reader for the node it stands on,
    // never reads, and reads the part itself (ROADMAP OF). The stream
    // stays alive to the end of this function, since the reader holds
    // it until the next input replaces it.
    let mut untouched = Stream::new(DOC);
    c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, untouched.obj()), S_OK)?;
    c.eq(u64::from(untouched.reads), 0)?;
    c.eq(untouched.pos as u64, 0)?;
    c.ok(untouched.used & used::STREAM_IID != 0, u64::from(untouched.used))?;
    // And the first read is what takes it.
    let mut ty = 0xdead_beefu32;
    c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
    c.eq(u64::from(ty), u64::from(NODE_XML_DECLARATION))?;
    c.ok(untouched.reads >= 1, u64::from(untouched.reads))?;
    c.ok(untouched.pos > 0, untouched.pos as u64)?;

    // Documents that are not well formed: the Read that meets the error
    // answers it, and the reader then stays in the Error read state.
    // Setting the input again is what starts it over, which every entry
    // after the first relies on.
    for bad in BADS {
        let mut input = Stream::new(bad.doc);
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, input.obj()), S_OK)?;
        let mut hr = S_OK;
        let mut reads: u32 = 0;
        // The node each read hands out, kept for the measuring print:
        // where gala's reader and Windows' part company it is a node one
        // of them makes and the other refuses, and the count alone does
        // not say which.
        let mut types = [0u32; 16];
        while hr == S_OK && reads < 16 {
            let mut ty = 0xdead_beefu32;
            hr = call!(reader, READ, fn(*mut u32) -> HResult, &mut ty);
            types[reads as usize] = ty;
            reads += 1;
        }
        if MEASURE {
            let mut line = Line::new();
            line = line
                .s(NAME.as_bytes())
                .s(b": bad hr=")
                .hex(hr as u32 as u64)
                .s(b" reads=")
                .dec(u64::from(reads))
                .s(b" types=");
            for (i, &ty) in types.iter().enumerate().take(reads as usize) {
                if i > 0 {
                    line = line.s(b",");
                }
                line = line.dec(u64::from(ty));
            }
            line.s(b" doc=").s(bad.doc).s(b" -- ").s(bad.what.as_bytes()).s(b"\r\n").print();
        }
        c.hr(hr, bad.hr)?;
        // Either reader's count, since one row has one of each.
        c.ok(reads == bad.reads || reads == bad.win, u64::from(reads))?;
        let (hr, state) = property(reader, PROP_READ_STATE);
        c.hr(hr, S_OK)?;
        c.eq(state as u64, READ_STATE_ERROR as u64)?;
    }

    // A reader whose input is set again reads from the start.
    let mut again = Stream::new(b"<x>1</x>");
    c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, again.obj()), S_OK)?;
    let mut ty = 0xdead_beefu32;
    c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
    c.eq(u64::from(ty), u64::from(NODE_ELEMENT))?;
    let (hr, state) = property(reader, PROP_READ_STATE);
    c.hr(hr, S_OK)?;
    c.eq(state as u64, READ_STATE_INTERACTIVE as u64)?;
    let (hr, p, len) = string(reader, GET_LOCAL_NAME);
    c.hr(hr, S_OK)?;
    c.text(p, len, "x")?;

    // Release gives up the last reference.
    c.eq(u64::from(call!(reader, RELEASE, fn() -> u32,)), 0)?;

    // The writer, which is the half of xmllite.dll Word reaches next.
    props::check(&mut c)?;
    writer::check(&mut c)?;

    // What says a document's encoding when no mark does, which is how
    // Word's own parts arrive.
    encodings::check(&mut c)?;

    // The part a Word package is opened through.
    content_types::check(&mut c)?;
    relationships::check(&mut c)?;

    // And how long what it hands back lives.
    lifetime::check(&mut c)?;
    interning::check(&mut c)?;

    // Where every attribute is and what a node's base URI is
    // (`places`), a value read in chunks (`chunks`), and what a reader
    // does with a document type declaration (`dtd`): each over a
    // document and a reader of its own.
    places::check(&mut c)?;
    chunks::check(&mut c)?;
    dtd::check(&mut c)?;

    // What the reader says about the node it is on in each of its read
    // states, which is what Word's package reader asks before it reads.
    states::check(&mut c)?;
    if c.1 != 0 {
        return Err(c.1);
    }
    Ok(c.0)
}

/// How long the strings a reader hands out live.
///
/// Every getter answers with a pointer, and a program decides for
/// itself when it reads what the pointer points at: Word's package
/// reader takes the `PartName` of a part, moves on to the next
/// attribute to take its `ContentType`, and hands the part name it
/// kept to Office's name service, which refuses a name holding a
/// character above 0x7f. So a reader that frees a string when it moves
/// on does not answer wrongly -- it answers with freed memory, whose
/// characters are whatever the allocator left behind, and the program
/// reports the package corrupt.
///
/// Measured on Windows, all of it: an attribute's value and its local
/// name still read after MoveToNextAttribute, after MoveToElement, and
/// after every further Read to the end of the document; the element's
/// own name outlives the walk of its attributes; and two occurrences
/// of the same name answer with different pointers, so the strings are
/// not shared but appended to a store that is never reused while the
/// input lasts.
mod lifetime {
    use super::*;

    pub fn check(c: &mut Checks) -> Result<(), u32> {
        let mut stream = Stream::new(DOC);
        let mut reader: Obj = null_mut();
        // SAFETY: a plain call; the IID and the out pointer are ours.
        c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut reader, null_mut()) }, S_OK)?;
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, stream.obj()), S_OK)?;

        // To the root element, which has four attributes.
        let mut ty = 0xdead_beefu32;
        loop {
            c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
            if ty == NODE_ELEMENT {
                break;
            }
        }
        c.eq(u64::from(attribute_count(reader)), 4)?;

        // The element's own name, kept while its attributes are walked.
        let (hr, el, el_len) = string(reader, GET_LOCAL_NAME);
        c.hr(hr, S_OK)?;
        c.text(el, el_len, "r")?;

        // The first attribute's value and local name, kept from here
        // to the end of the document.
        c.hr(call!(reader, MOVE_TO_FIRST_ATTRIBUTE, fn() -> HResult,), S_OK)?;
        let (hr, value, value_len) = string(reader, GET_VALUE);
        c.hr(hr, S_OK)?;
        c.text(value, value_len, "urn:d")?;
        let (hr, local, local_len) = string(reader, GET_LOCAL_NAME);
        c.hr(hr, S_OK)?;
        c.text(local, local_len, "xmlns")?;
        let first = value;

        // Walking the rest of the attributes leaves both readable, and
        // hands out a pointer of its own for every one of them.
        while call!(reader, MOVE_TO_NEXT_ATTRIBUTE, fn() -> HResult,) == S_OK {
            let (_, p, _) = string(reader, GET_VALUE);
            c.ok(p != first, p as u64)?;
            c.text(value, value_len, "urn:d")?;
            c.text(local, local_len, "xmlns")?;
            c.text(el, el_len, "r")?;
        }

        // And so does going back to the element.
        c.hr(call!(reader, MOVE_TO_ELEMENT, fn() -> HResult,), S_OK)?;
        c.text(value, value_len, "urn:d")?;
        c.text(local, local_len, "xmlns")?;
        c.text(el, el_len, "r")?;

        // Every node to the end of the document, after each of which
        // the strings the first element handed out still read.
        let mut nodes = 0;
        while call!(reader, READ, fn(*mut u32) -> HResult, &mut ty) == S_OK {
            nodes += 1;
            c.text(value, value_len, "urn:d")?;
            c.text(local, local_len, "xmlns")?;
            c.text(el, el_len, "r")?;
            if nodes > 64 {
                break;
            }
        }
        c.ok(nodes > 1, nodes)?;
        c.text(value, value_len, "urn:d")?;
        c.text(local, local_len, "xmlns")?;
        c.text(el, el_len, "r")?;

        // And past the input being replaced, which is the boundary a
        // program crosses when it opens the next part of a package
        // while it still holds a name out of this one: another document
        // is set, and until it is read the strings of this one still
        // read (measured on Windows' reader, whose buffer the next read
        // writes over in place).
        let mut next = Stream::new(b"<other k=\"v\"><e/></other>");
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, next.obj()), S_OK)?;
        c.text(value, value_len, "urn:d")?;
        c.text(local, local_len, "xmlns")?;
        c.text(el, el_len, "r")?;
        // The reader itself is a reader with an input and nothing read:
        // its own answers are the empty ones, not the document before.
        let (hr, p, p_len) = string(reader, GET_LOCAL_NAME);
        c.hr(hr, S_OK)?;
        c.text(p, p_len, "")?;
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_ELEMENT))?;
        let (hr, el2, el2_len) = string(reader, GET_LOCAL_NAME);
        c.hr(hr, S_OK)?;
        c.text(el2, el2_len, "other")?;

        c.eq(u64::from(call!(reader, RELEASE, fn() -> u32,)), 0)
    }

    /// How many attributes the node the reader is on has.
    fn attribute_count(reader: Obj) -> u32 {
        let mut n = 0u32;
        call!(reader, GET_ATTRIBUTE_COUNT, fn(*mut u32) -> HResult, &mut n);
        n
    }
}

/// Which strings the reader hands out are the same pointer twice.
///
/// XmlLite answers with one pointer per distinct name: the namespace of
/// two elements in one namespace is one pointer, two elements of the
/// same name share their local name's, and asking twice on one node
/// gives the same pointer back. The namespace of a namespace
/// declaration and its local name are not even in the document's
/// memory -- they are constants in the reader's own image, the same
/// pointer in every document and every reader.
///
/// A program may key on that identity rather than on the text, and MSO
/// does: Word's package reader interns what it is given and looks the
/// pointer up again on the next part, so a reader that answers with a
/// fresh allocation each time leaves it with a lookup that cannot match
/// -- the -1 it then indexes its table with is the access violation
/// that ended every `office_word` run before this (ROADMAP OF). All of
/// it measured on Windows.
mod interning {
    use super::*;

    const ONE: &[u8] = b"<Types xmlns=\"urn:ct\">\
         <Default Extension=\"rels\" ContentType=\"a\"/>\
         <Default Extension=\"xml\" ContentType=\"b\"/>\
         <Same k=\"same\" j=\"same\"/>\
         </Types>";
    const TWO: &[u8] =
        b"<Relationships xmlns=\"urn:rel\"><Relationship Id=\"rId1\"/></Relationships>";

    /// The pointer a getter answers with, and nothing about the text:
    /// identity is what this is about.
    fn at(reader: Obj, method: usize) -> *const u16 {
        let (hr, p, _) = string(reader, method);
        if hr != S_OK {
            return core::ptr::null();
        }
        p
    }

    /// To the next element, which is what the walk here is made of.
    fn to_element(c: &mut Checks, reader: Obj) -> Result<(), u32> {
        let mut ty = 0xdead_beefu32;
        loop {
            c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
            if ty == NODE_ELEMENT {
                return Ok(());
            }
        }
    }

    pub fn check(c: &mut Checks) -> Result<(), u32> {
        let mut first = Stream::new(ONE);
        let mut reader: Obj = null_mut();
        // SAFETY: a plain call; the IID and the out pointer are ours.
        c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut reader, null_mut()) }, S_OK)?;
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, first.obj()), S_OK)?;

        // The root, whose namespace every element of the document is in.
        to_element(c, reader)?;
        let root_ns = at(reader, GET_NAMESPACE_URI);
        c.ok(!root_ns.is_null(), 0)?;
        // Asked twice on one node: the same pointer.
        c.eq(at(reader, GET_NAMESPACE_URI) as u64, root_ns as u64)?;
        let root_local = at(reader, GET_LOCAL_NAME);

        // The namespace declaration's own namespace and local name,
        // which the reader answers from its image.
        c.hr(call!(reader, MOVE_TO_NEXT_ATTRIBUTE, fn() -> HResult,), S_OK)?;
        let xmlns_ns = at(reader, GET_NAMESPACE_URI);
        let xmlns_local = at(reader, GET_LOCAL_NAME);
        c.ok(!xmlns_ns.is_null(), 0)?;
        // The declaration's value is the namespace it declares, and the
        // root is answered for with that very pointer: one string, not
        // two of the same text. Word's package reader interns the value
        // and looks the element's namespace up under it, so two pointers
        // leave it with nothing to find (ROADMAP OF).
        c.eq(at(reader, GET_VALUE) as u64, root_ns as u64)?;
        c.hr(call!(reader, MOVE_TO_ELEMENT, fn() -> HResult,), S_OK)?;

        // The first child: in the root's namespace, and the same
        // pointer for it.
        to_element(c, reader)?;
        let child_ns = at(reader, GET_NAMESPACE_URI);
        let child_local = at(reader, GET_LOCAL_NAME);
        c.eq(child_ns as u64, root_ns as u64)?;
        c.ok(child_local != root_local, child_local as u64)?;
        c.hr(call!(reader, MOVE_TO_NEXT_ATTRIBUTE, fn() -> HResult,), S_OK)?;
        let attr_local = at(reader, GET_LOCAL_NAME);
        c.hr(call!(reader, MOVE_TO_ELEMENT, fn() -> HResult,), S_OK)?;

        // The second child, of the same name: its local name and its
        // namespace are the first's pointers, and its attribute's name
        // is a pointer of its own (measured: element names are one
        // pointer each, attribute names are not).
        to_element(c, reader)?;
        c.eq(at(reader, GET_NAMESPACE_URI) as u64, root_ns as u64)?;
        c.eq(at(reader, GET_LOCAL_NAME) as u64, child_local as u64)?;
        c.hr(call!(reader, MOVE_TO_NEXT_ATTRIBUTE, fn() -> HResult,), S_OK)?;
        c.ok(at(reader, GET_LOCAL_NAME) != attr_local, attr_local as u64)?;

        // An ordinary value is the node's own, though: two attributes
        // whose value is the same text are two pointers (measured), so
        // what is shared is the namespaces and the element names and not
        // every string of one text.
        to_element(c, reader)?;
        c.hr(call!(reader, MOVE_TO_NEXT_ATTRIBUTE, fn() -> HResult,), S_OK)?;
        let one_value = at(reader, GET_VALUE);
        c.hr(call!(reader, MOVE_TO_NEXT_ATTRIBUTE, fn() -> HResult,), S_OK)?;
        c.ok(at(reader, GET_VALUE) != one_value, one_value as u64)?;

        // And another document on the same reader: the namespace
        // declaration's two strings are the same pointers again, which
        // is the identity a package reader keeps across its parts.
        let mut second = Stream::new(TWO);
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, second.obj()), S_OK)?;
        to_element(c, reader)?;
        c.hr(call!(reader, MOVE_TO_NEXT_ATTRIBUTE, fn() -> HResult,), S_OK)?;
        c.eq(at(reader, GET_NAMESPACE_URI) as u64, xmlns_ns as u64)?;
        c.eq(at(reader, GET_LOCAL_NAME) as u64, xmlns_local as u64)?;

        c.eq(u64::from(call!(reader, RELEASE, fn() -> u32,)), 0)
    }
}

/// A Word package's relationships, the part Word reads straight after
/// its content types.
///
/// `_rels/.rels` names the main document part, and an `office_word`
/// startup reads it 90 ms after `[Content_Types].xml` -- the two
/// `SetInput`s, 1312 bytes and 590, are the whole of what the package
/// reader asks of XmlLite before Word has a document. Every node is
/// checked against what Windows' own reader answers for these bytes,
/// because a package part read differently is a template that will not
/// open and the failure carries no other sign.
/// What the reader takes a document's encoding to be when no byte order
/// mark says so.
///
/// Word writes its own package parts in UTF-16 with ByteOrderMark
/// turned off (`writer::output_marks`), hands each to a reader and
/// reads it straight back, so this is the shape its own documents
/// arrive in: UTF-16, no mark, and often no declaration either. Taken
/// for UTF-8 such a part reads as a name no element has, every other
/// character a NUL (ROADMAP OF).
///
/// Two answers here were measured and are not gala's: a UTF-8 document
/// whose declaration says `utf-16` is 0xc00cee03 at the first Read, and
/// a UTF-16 one whose declaration says `utf-8` is 0xc00cee40. gala's
/// decoder reads the bytes and never the declaration's name, so it
/// takes both documents and reads them through. The rows below are what
/// it does answer for, each measured on Windows.
mod encodings {
    use super::*;

    const MX_E_ENCODINGSIGNATURE: HResult = 0xc00c_ee04u32 as HResult;

    /// A document, the first Read's answer and the node it hands out.
    /// Every one of them is `<root/>`, so what the element is called
    /// says the text was decoded and not merely taken.
    struct Doc {
        what: &'static str,
        bytes: &'static [u8],
        hr: HResult,
        ty: u32,
    }

    const fn d(what: &'static str, bytes: &'static [u8], hr: HResult, ty: u32) -> Doc {
        Doc { what, bytes, hr, ty }
    }

    const DOCS: &[Doc] = &[
        d("utf-8", b"<root/>", S_OK, NODE_ELEMENT),
        d("utf-16le, no mark", b"<\0r\0o\0o\0t\0/\0>\0", S_OK, NODE_ELEMENT),
        d("utf-16be, no mark", b"\0<\0r\0o\0o\0t\0/\0>", S_OK, NODE_ELEMENT),
        d("utf-16le, mark", b"\xff\xfe<\0r\0o\0o\0t\0/\0>\0", S_OK, NODE_ELEMENT),
        d("utf-16be, mark", b"\xfe\xff\0<\0r\0o\0o\0t\0/\0>", S_OK, NODE_ELEMENT),
        d(
            "utf-16le declaration, no mark",
            b"<\0?\0x\0m\0l\0 \0v\0e\0r\0s\0i\0o\0n\0=\0\"\x001\0.\x000\0\"\0?\0>\0\
              <\0r\0o\0o\0t\0/\0>\0",
            S_OK,
            NODE_XML_DECLARATION,
        ),
        d(
            "utf-16be declaration, no mark",
            b"\0<\0?\0x\0m\0l\0 \0v\0e\0r\0s\0i\0o\0n\0=\0\"\x001\0.\x000\0\"\0?\0>\
              \0<\0r\0o\0o\0t\0/\0>",
            S_OK,
            NODE_XML_DECLARATION,
        ),
        // Bytes that do not pair up, mark or no mark.
        d("utf-16le, odd byte count", b"<\0r\0o\0o\0t\0/\0>", MX_E_ENCODINGSIGNATURE, NODE_NONE),
        d(
            "utf-16le, mark, odd byte count",
            b"\xff\xfe<\0r\0o\0o\0t\0/\0>",
            MX_E_ENCODINGSIGNATURE,
            NODE_NONE,
        ),
        // Enough bytes to say UTF-16 and nothing else: the text ends
        // inside the markup, which is where the document ends.
        d("a lone '<' in utf-16", b"<\0", MX_E_INPUTEND, NODE_NONE),
    ];

    pub fn check(c: &mut Checks) -> Result<(), u32> {
        for doc in DOCS {
            let mut reader: Obj = null_mut();
            // SAFETY: out pointers we own, and no malloc of our own.
            c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut reader, null_mut()) }, S_OK)?;
            let mut stream = Stream::new(doc.bytes);
            c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, stream.obj()), S_OK)?;
            let mut ty = 0xdead_beefu32;
            let hr = call!(reader, READ, fn(*mut u32) -> HResult, &mut ty);
            Line::new()
                .s(NAME.as_bytes())
                .s(b": encoding ")
                .s(doc.what.as_bytes())
                .s(b" ")
                .dec(doc.bytes.len() as u64)
                .s(b" bytes hr=")
                .hex(hr as u32 as u64)
                .s(b" type=")
                .dec(u64::from(ty))
                .s(b"\r\n")
                .print();
            c.hr(hr, doc.hr)?;
            c.eq(u64::from(ty), u64::from(doc.ty))?;
            if doc.hr == S_OK {
                // Past the declaration, where there is one, to the
                // element the document is named for.
                if ty == NODE_XML_DECLARATION {
                    c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
                    c.eq(u64::from(ty), u64::from(NODE_ELEMENT))?;
                }
                let (hr, p, len) = string(reader, GET_LOCAL_NAME);
                c.hr(hr, S_OK)?;
                c.text(p, len, "root")?;
            }
            c.eq(u64::from(call!(reader, RELEASE, fn() -> u32,)), 0)?;
        }
        Ok(())
    }
}

mod relationships {
    use super::*;

    /// The part as the template carries it: UTF-8, CRLF after the
    /// declaration, every element on the one line after it.
    const DOC: &[u8] = b"\
         <?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         \r\n\
         <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         <Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties\" Target=\"docProps/app.xml\"/>\
         <Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/>\
         <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>\
         </Relationships>";

    /// The namespace every element of the part is in.
    const NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";

    /// One node the reader must hand out, in order: its type, depth,
    /// line, position, whether it is an empty element, its qualified
    /// name, its namespace and its value. Windows' own answers.
    struct Node {
        ty: u32,
        depth: u32,
        line: u32,
        pos: u32,
        empty: bool,
        qname: &'static str,
        ns: &'static str,
        value: &'static str,
        attrs: &'static [(&'static str, &'static str)],
    }

    const WANT: &[Node] = &[
        Node {
            ty: NODE_XML_DECLARATION,
            depth: 0,
            line: 1,
            pos: 3,
            empty: false,
            qname: "xml",
            ns: "",
            value: "",
            attrs: &[("version", "1.0"), ("encoding", "UTF-8"), ("standalone", "yes")],
        },
        Node {
            ty: NODE_WHITESPACE,
            depth: 0,
            line: 1,
            pos: 56,
            empty: false,
            qname: "",
            ns: "",
            value: "\n",
            attrs: &[],
        },
        Node {
            ty: NODE_ELEMENT,
            depth: 0,
            line: 2,
            pos: 2,
            empty: false,
            qname: "Relationships",
            ns: NS,
            value: "",
            attrs: &[("xmlns", NS)],
        },
        Node {
            ty: NODE_ELEMENT,
            depth: 1,
            line: 2,
            pos: 86,
            empty: true,
            qname: "Relationship",
            ns: NS,
            value: "",
            attrs: &[
                ("Id", "rId3"),
                (
                    "Type",
                    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties",
                ),
                ("Target", "docProps/app.xml"),
            ],
        },
        Node {
            ty: NODE_ELEMENT,
            depth: 1,
            line: 2,
            pos: 232,
            empty: true,
            qname: "Relationship",
            ns: NS,
            value: "",
            attrs: &[
                ("Id", "rId2"),
                (
                    "Type",
                    "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties",
                ),
                ("Target", "docProps/core.xml"),
            ],
        },
        Node {
            ty: NODE_ELEMENT,
            depth: 1,
            line: 2,
            pos: 377,
            empty: true,
            qname: "Relationship",
            ns: NS,
            value: "",
            attrs: &[
                ("Id", "rId1"),
                (
                    "Type",
                    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
                ),
                ("Target", "word/document.xml"),
            ],
        },
        Node {
            ty: NODE_END_ELEMENT,
            depth: 1,
            line: 2,
            pos: 520,
            empty: false,
            qname: "Relationships",
            ns: NS,
            value: "",
            attrs: &[],
        },
    ];

    pub fn check(c: &mut Checks) -> Result<(), u32> {
        c.eq(DOC.len() as u64, 590)?;
        let mut reader: Obj = null_mut();
        // SAFETY: out pointers we own, and no malloc of our own.
        c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut reader, null_mut()) }, S_OK)?;
        let mut stream = Stream::new(DOC);
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, stream.obj()), S_OK)?;

        let mut seen = 0usize;
        loop {
            let mut ty = 0u32;
            let hr = call!(reader, READ, fn(*mut u32) -> HResult, &mut ty);
            if hr == S_FALSE {
                break;
            }
            c.hr(hr, S_OK)?;
            if seen >= WANT.len() {
                c.ok(false, seen as u64)?;
                break;
            }
            let want = &WANT[seen];
            c.eq(u64::from(ty), u64::from(want.ty))?;
            c.eq(u64::from(u32_at(reader, GET_DEPTH).1), u64::from(want.depth))?;
            c.eq(u64::from(u32_at(reader, GET_LINE_NUMBER).1), u64::from(want.line))?;
            c.eq(u64::from(u32_at(reader, GET_LINE_POSITION).1), u64::from(want.pos))?;
            c.eq(u64::from(empty_element(reader)), u64::from(want.empty))?;

            let (hr, p, len) = string(reader, GET_QUALIFIED_NAME);
            c.hr(hr, S_OK)?;
            // By length and not to a NUL: the declaration's qualified
            // name is the only string XmlLite hands out that is not
            // NUL-terminated (measured), a space following its three
            // characters.
            named(c, p, len, want.qname)?;
            let (hr, p, len) = string(reader, GET_NAMESPACE_URI);
            c.hr(hr, S_OK)?;
            c.text(p, len, want.ns)?;
            let (hr, p, len) = string(reader, GET_VALUE);
            c.hr(hr, S_OK)?;
            c.text(p, len, want.value)?;
            c.eq(u64::from(u32_at(reader, GET_ATTRIBUTE_COUNT).1), want.attrs.len() as u64)?;

            // Every attribute, in order, and every one of them ASCII:
            // Office's name service refuses a part name that is not.
            let mut n = 0usize;
            let mut hr = call!(reader, MOVE_TO_FIRST_ATTRIBUTE, fn() -> HResult,);
            while hr == S_OK {
                if n >= want.attrs.len() {
                    c.ok(false, n as u64)?;
                    break;
                }
                let (h, p, len) = string(reader, GET_QUALIFIED_NAME);
                c.hr(h, S_OK)?;
                c.text(p, len, want.attrs[n].0)?;
                let (h, p, len) = string(reader, GET_VALUE);
                c.hr(h, S_OK)?;
                c.text(p, len, want.attrs[n].1)?;
                c.ok(ascii(p), u64::from(len))?;
                n += 1;
                hr = call!(reader, MOVE_TO_NEXT_ATTRIBUTE, fn() -> HResult,);
            }
            c.hr(hr, S_FALSE)?;
            c.eq(n as u64, want.attrs.len() as u64)?;
            // The walk leaves the reader on the last attribute, where
            // MoveToElement takes it back; a node with none was never
            // moved off, and answers S_FALSE (measured).
            let back = if want.attrs.is_empty() { S_FALSE } else { S_OK };
            c.hr(call!(reader, MOVE_TO_ELEMENT, fn() -> HResult,), back)?;
            seen += 1;
        }
        c.eq(seen as u64, WANT.len() as u64)?;
        c.eq(u64::from(call!(reader, RELEASE, fn() -> u32,)), 0)
    }

    /// A string the reader answered, compared over the length it
    /// answered with and no further.
    #[track_caller]
    fn named(c: &mut Checks, p: *const u16, len: u32, want: &str) -> Result<(), u32> {
        let mut same = len as usize == want.chars().count();
        if same && !p.is_null() {
            for (i, ch) in want.encode_utf16().enumerate() {
                // SAFETY: the reader answered with `len` units here.
                if unsafe { *p.add(i) } != ch {
                    same = false;
                    break;
                }
            }
        }
        c.ok(same, u64::from(len))
    }

    /// Whether a NUL-terminated wide string is ASCII throughout.
    fn ascii(p: *const u16) -> bool {
        if p.is_null() {
            return true;
        }
        let mut i = 0;
        loop {
            // SAFETY: a NUL-terminated string the reader handed out.
            let c = unsafe { *p.add(i) };
            if c == 0 {
                return true;
            }
            if c >= 0x80 {
                return false;
            }
            i += 1;
        }
    }

    /// IsEmptyElement, as 0 or 1.
    fn empty_element(reader: Obj) -> u32 {
        u32::from(call!(reader, IS_EMPTY_ELEMENT, fn() -> i32,) != 0)
    }
}

/// Office's own `[Content_Types].xml`, the part every Word package is
/// opened through. Word's package reader parses it with XmlLite and
/// hands each `PartName` it finds to Office's name service, which
/// refuses a part name holding a character above 0x7f -- so a value this
/// reader hands back wrong is a template Word reports as corrupt rather
/// than a document it opens. The whole part is checked, string for
/// string, because that is the granularity the failure has.
mod content_types {
    use super::*;

    /// The part as a Word template carries it: UTF-8, CRLF after the
    /// declaration, every element on the one line after it.
    const DOC: &[u8] = b"\
         <?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         \r\n\
         <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
         <Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml\"/>\
         <Override PartName=\"/word/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml\"/>\
         <Override PartName=\"/word/settings.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml\"/>\
         <Override PartName=\"/word/webSettings.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.webSettings+xml\"/>\
         <Override PartName=\"/word/fontTable.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.fontTable+xml\"/>\
         <Override PartName=\"/word/theme/theme1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.theme+xml\"/>\
         <Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>\
         <Override PartName=\"/docProps/app.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.extended-properties+xml\"/>\
         </Types>";

    /// Every element the reader hands out, in order, with its attributes
    /// as (qualified name, value). A namespace declaration is an
    /// attribute to XmlLite like any other, which is measured here.
    const WANT: &[(&str, &[(&str, &str)])] = &[
        ("Types", &[("xmlns", "http://schemas.openxmlformats.org/package/2006/content-types")]),
        (
            "Default",
            &[
                ("Extension", "rels"),
                ("ContentType", "application/vnd.openxmlformats-package.relationships+xml"),
            ],
        ),
        ("Default", &[("Extension", "xml"), ("ContentType", "application/xml")]),
        (
            "Override",
            &[
                ("PartName", "/word/document.xml"),
                (
                    "ContentType",
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
                ),
            ],
        ),
        (
            "Override",
            &[
                ("PartName", "/word/styles.xml"),
                (
                    "ContentType",
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml",
                ),
            ],
        ),
        (
            "Override",
            &[
                ("PartName", "/word/settings.xml"),
                (
                    "ContentType",
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml",
                ),
            ],
        ),
        (
            "Override",
            &[
                ("PartName", "/word/webSettings.xml"),
                (
                    "ContentType",
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.webSettings+xml",
                ),
            ],
        ),
        (
            "Override",
            &[
                ("PartName", "/word/fontTable.xml"),
                (
                    "ContentType",
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.fontTable+xml",
                ),
            ],
        ),
        (
            "Override",
            &[
                ("PartName", "/word/theme/theme1.xml"),
                ("ContentType", "application/vnd.openxmlformats-officedocument.theme+xml"),
            ],
        ),
        (
            "Override",
            &[
                ("PartName", "/docProps/core.xml"),
                ("ContentType", "application/vnd.openxmlformats-package.core-properties+xml"),
            ],
        ),
        (
            "Override",
            &[
                ("PartName", "/docProps/app.xml"),
                (
                    "ContentType",
                    "application/vnd.openxmlformats-officedocument.extended-properties+xml",
                ),
            ],
        ),
    ];

    /// Whether a NUL-terminated wide string is ASCII throughout, which
    /// is what Office asserts of a part name.
    fn ascii(p: *const u16) -> bool {
        if p.is_null() {
            return true;
        }
        let mut i = 0;
        loop {
            // SAFETY: a NUL-terminated string from the reader, read up
            // to its NUL.
            let c = unsafe { *p.add(i) };
            if c == 0 {
                return true;
            }
            if c >= 0x80 {
                return false;
            }
            i += 1;
        }
    }

    pub fn check(c: &mut Checks) -> Result<(), u32> {
        let mut reader: Obj = null_mut();
        // SAFETY: out pointers we own, and no malloc of our own.
        c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut reader, null_mut()) }, S_OK)?;
        let mut stream = Stream::new(DOC);
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, stream.obj()), S_OK)?;

        let mut seen = 0usize;
        let mut ends = 0u32;
        loop {
            let mut ty = 0u32;
            let hr = call!(reader, READ, fn(*mut u32) -> HResult, &mut ty);
            if hr == S_FALSE {
                break;
            }
            c.hr(hr, S_OK)?;
            if ty == NODE_END_ELEMENT {
                ends += 1;
                continue;
            }
            if ty != NODE_ELEMENT {
                continue;
            }
            if seen >= WANT.len() {
                c.ok(false, seen as u64)?;
                break;
            }
            let (name, attrs) = WANT[seen];
            let (hr, p, len) = string(reader, GET_QUALIFIED_NAME);
            c.hr(hr, S_OK)?;
            c.text(p, len, name)?;

            let mut n = 0usize;
            let mut hr = call!(reader, MOVE_TO_FIRST_ATTRIBUTE, fn() -> HResult,);
            while hr == S_OK {
                if n >= attrs.len() {
                    c.ok(false, n as u64)?;
                    break;
                }
                let (h, p, len) = string(reader, GET_QUALIFIED_NAME);
                c.hr(h, S_OK)?;
                c.text(p, len, attrs[n].0)?;
                let (h, p, len) = string(reader, GET_VALUE);
                c.hr(h, S_OK)?;
                c.text(p, len, attrs[n].1)?;
                c.ok(ascii(p), u64::from(len))?;
                n += 1;
                hr = call!(reader, MOVE_TO_NEXT_ATTRIBUTE, fn() -> HResult,);
            }
            c.hr(hr, S_FALSE)?;
            c.eq(n as u64, attrs.len() as u64)?;
            c.hr(call!(reader, MOVE_TO_ELEMENT, fn() -> HResult,), S_OK)?;
            seen += 1;
        }

        // Ten parts and the root, and the root's end tag is the only one
        // the document has: every other element closes itself.
        c.eq(seen as u64, WANT.len() as u64)?;
        c.eq(u64::from(ends), 1)?;
        c.eq(u64::from(call!(reader, RELEASE, fn() -> u32,)), 0)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------
// Where an attribute is, and the base URI.
// ---------------------------------------------------------------------

/// Every attribute has a line and a position of its own, which are not
/// the element's: a start tag may be written over as many lines as it
/// has attributes, and the position is the column its *name* starts at.
/// Measured on Windows over the document below, whose root's tag is
/// spread over four lines, one of them indented with a tab (which
/// counts as one character like any other).
///
/// The XML declaration's pseudo-attributes have places too, counted in
/// the declaration's own line: `version` at 7, `encoding` at 21 and
/// `standalone` at 38 of `<?xml version="1.0" encoding="utf-8"
/// standalone="yes"?>`.
///
/// GetBaseUri is here as well, because it is the other thing a caller
/// asks about where a node came from: Windows answers S_OK with an
/// empty string of length 0 for a reader whose input is a stream, which
/// is the only kind of input either reader is given.
mod places {
    use super::*;

    const GET_BASE_URI: usize = 18;

    /// One literal line: a `\` at the end of a Rust string literal eats
    /// the line end *and* the next line's indentation, which would take
    /// the very line breaks under test out of the document.
    const DOC: &[u8] = b"<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<r xmlns=\"urn:d\"\n   xmlns:a=\"urn:a\"\n   k=\"v\"\n\ta:j=\"w\">text</r>\n";

    /// An attribute and where it is, as the reader answers.
    struct Place {
        qname: &'static str,
        line: u32,
        pos: u32,
    }

    /// The declaration's pseudo-attributes, in MoveToNextAttribute's
    /// order.
    const DECL: &[Place] = &[
        Place { qname: "version", line: 1, pos: 7 },
        Place { qname: "encoding", line: 1, pos: 21 },
        Place { qname: "standalone", line: 1, pos: 38 },
    ];

    /// The root's attributes: one per line of its start tag.
    const ROOT: &[Place] = &[
        Place { qname: "xmlns", line: 2, pos: 4 },
        Place { qname: "xmlns:a", line: 3, pos: 4 },
        Place { qname: "k", line: 4, pos: 4 },
        Place { qname: "a:j", line: 5, pos: 2 },
    ];

    /// Where the reader says it is.
    fn at(c: &mut Checks, reader: Obj, line: u32, pos: u32) -> Result<(), u32> {
        let (hr, got) = u32_at(reader, GET_LINE_NUMBER);
        c.hr(hr, S_OK)?;
        c.eq(u64::from(got), u64::from(line))?;
        let (hr, got) = u32_at(reader, GET_LINE_POSITION);
        c.hr(hr, S_OK)?;
        c.eq(u64::from(got), u64::from(pos))
    }

    /// GetBaseUri: S_OK, the empty string, length 0.
    fn no_base_uri(c: &mut Checks, reader: Obj) -> Result<(), u32> {
        let (hr, p, len) = string(reader, GET_BASE_URI);
        c.hr(hr, S_OK)?;
        c.text(p, len, "")
    }

    /// Walks `want`'s attributes and comes back to the element, which
    /// is at `line`/`pos` itself.
    fn attrs(c: &mut Checks, reader: Obj, want: &[Place], line: u32, pos: u32) -> Result<(), u32> {
        for (i, a) in want.iter().enumerate() {
            let slot = if i == 0 { MOVE_TO_FIRST_ATTRIBUTE } else { MOVE_TO_NEXT_ATTRIBUTE };
            c.hr(call!(reader, slot, fn() -> HResult,), S_OK)?;
            let (hr, p, qlen) = string(reader, GET_QUALIFIED_NAME);
            c.hr(hr, S_OK)?;
            c.text(p, qlen, a.qname)?;
            at(c, reader, a.line, a.pos)?;
            // A base URI is as empty on an attribute as on the node.
            no_base_uri(c, reader)?;
        }
        c.hr(call!(reader, MOVE_TO_NEXT_ATTRIBUTE, fn() -> HResult,), S_FALSE)?;
        // Back on the element: its own place again, not the last
        // attribute's.
        c.hr(call!(reader, MOVE_TO_ELEMENT, fn() -> HResult,), S_OK)?;
        at(c, reader, line, pos)
    }

    pub fn check(c: &mut Checks) -> Result<(), u32> {
        let mut reader: Obj = null_mut();
        // SAFETY: a plain call; the IID and the out pointer are ours.
        c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut reader, null_mut()) }, S_OK)?;
        // A reader with no input has no base URI either.
        no_base_uri(c, reader)?;
        let mut input = Stream::new(DOC);
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, input.obj()), S_OK)?;

        // The declaration, and its three pseudo-attributes.
        let mut ty = 0xdead_beefu32;
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_XML_DECLARATION))?;
        at(c, reader, 1, 3)?;
        no_base_uri(c, reader)?;
        attrs(c, reader, DECL, 1, 3)?;

        // The line end after it, then the root element, whose start tag
        // is four lines long.
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_WHITESPACE))?;
        at(c, reader, 1, 56)?;
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_ELEMENT))?;
        at(c, reader, 2, 2)?;
        attrs(c, reader, ROOT, 2, 2)?;

        // The text on the last of those lines, and the end tag.
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_TEXT))?;
        at(c, reader, 5, 10)?;
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_END_ELEMENT))?;
        at(c, reader, 5, 16)?;
        c.eq(u64::from(call!(reader, RELEASE, fn() -> u32,)), 0)
    }
}

// ---------------------------------------------------------------------
// ReadValueChunk.
// ---------------------------------------------------------------------

/// ReadValueChunk: a node's or an attribute's value a few UTF-16 units
/// at a time. Every answer below is measured on Windows:
///
/// - it writes up to the room it is given, says how many units it
///   wrote, and answers S_FALSE having written nothing once the value
///   is exhausted -- and for a node with no value at all (an element,
///   an end tag), a reader with no input, one past the end of its
///   document and one that refused it;
/// - room for nothing is S_OK having written nothing, and leaves the
///   value where it was;
/// - a surrogate pair is one character and is never split: a call with
///   room for only its first half writes neither and stops short;
/// - GetValue answers with what is left of the value from where the
///   chunks have got to, and hands it out whole: it does not move that
///   point -- a second GetValue answers the same again -- but every
///   later ReadValueChunk on that value answers S_FALSE, the two being
///   alternative ways of reading one value rather than two readers of
///   it;
/// - moving to an attribute, back to the element, or on to the next
///   node starts the value over, so an attribute read in chunks and
///   moved back to is read again from its start.
///
/// A NULL buffer with room asked for is not here: Windows faults on it,
/// and this program runs on Windows.
mod chunks {
    use super::*;

    const READ_VALUE_CHUNK: usize = 17;

    /// The root carries an attribute to read in chunks, then text, then
    /// an element whose text holds a character outside the BMP (a
    /// surrogate pair in UTF-16), then an empty element.
    const DOC: &[u8] = b"<r k=\"attrvalue\">abcdefgh<e>a\xf0\x9f\x98\x80b</e><f/></r>";

    /// The character that document holds outside the BMP, which is two
    /// UTF-16 units.
    const PAIR: &str = "\u{1f600}";

    /// One ReadValueChunk, with the room it is given and what it must
    /// answer: the HRESULT, the count and the units themselves.
    fn chunk(c: &mut Checks, reader: Obj, room: u32, hr: HResult, want: &str) -> Result<(), u32> {
        let mut buf = [0xffffu16; 16];
        let mut got = 0xdead_beefu32;
        let answer = call!(
            reader,
            READ_VALUE_CHUNK,
            fn(*mut u16, u32, *mut u32) -> HResult,
            buf.as_mut_ptr(),
            room,
            &mut got
        );
        c.hr(answer, hr)?;
        c.eq(u64::from(got), want.encode_utf16().count() as u64)?;
        let same = (got as usize) <= buf.len()
            && buf[..got as usize].iter().copied().eq(want.encode_utf16());
        c.ok(same, u64::from(got))
    }

    /// GetValue, which answers with what the chunks have left.
    fn value_is(c: &mut Checks, reader: Obj, want: &str) -> Result<(), u32> {
        let (hr, p, len) = string(reader, GET_VALUE);
        c.hr(hr, S_OK)?;
        c.text(p, len, want)
    }

    pub fn check(c: &mut Checks) -> Result<(), u32> {
        let mut reader: Obj = null_mut();
        // SAFETY: a plain call; the IID and the out pointer are ours.
        c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut reader, null_mut()) }, S_OK)?;
        // A reader with no input has no value to read in chunks.
        chunk(c, reader, 4, S_FALSE, "")?;

        let mut input = Stream::new(DOC);
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, input.obj()), S_OK)?;
        let mut ty = 0xdead_beefu32;

        // The root element: a node with no value of its own.
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_ELEMENT))?;
        chunk(c, reader, 4, S_FALSE, "")?;

        // Its attribute, four units at a time, then exhausted -- and
        // GetValue has nothing left to answer with.
        c.hr(call!(reader, MOVE_TO_FIRST_ATTRIBUTE, fn() -> HResult,), S_OK)?;
        chunk(c, reader, 4, S_OK, "attr")?;
        chunk(c, reader, 4, S_OK, "valu")?;
        chunk(c, reader, 4, S_OK, "e")?;
        chunk(c, reader, 4, S_FALSE, "")?;
        value_is(c, reader, "")?;
        // Moving to it again reads it from the start.
        c.hr(call!(reader, MOVE_TO_FIRST_ATTRIBUTE, fn() -> HResult,), S_OK)?;
        chunk(c, reader, 4, S_OK, "attr")?;
        // And back on the element there is nothing to read again.
        c.hr(call!(reader, MOVE_TO_ELEMENT, fn() -> HResult,), S_OK)?;
        chunk(c, reader, 4, S_FALSE, "")?;

        // The text: room for nothing moves nothing, three units at a
        // time, and GetValue then answers with the rest of it -- twice,
        // and without moving on -- after which the chunks are done.
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_TEXT))?;
        chunk(c, reader, 0, S_OK, "")?;
        chunk(c, reader, 3, S_OK, "abc")?;
        value_is(c, reader, "defgh")?;
        value_is(c, reader, "defgh")?;
        chunk(c, reader, 3, S_FALSE, "")?;
        value_is(c, reader, "defgh")?;

        // The element whose text holds a surrogate pair: two units of
        // room write the one unit before it, then the pair whole, then
        // the one after it.
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_ELEMENT))?;
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_TEXT))?;
        chunk(c, reader, 2, S_OK, "a")?;
        chunk(c, reader, 2, S_OK, PAIR)?;
        chunk(c, reader, 2, S_OK, "b")?;
        chunk(c, reader, 2, S_FALSE, "")?;

        // To the end of the document, and past it.
        loop {
            let hr = call!(reader, READ, fn(*mut u32) -> HResult, &mut ty);
            if hr != S_OK {
                c.hr(hr, S_FALSE)?;
                break;
            }
        }
        chunk(c, reader, 4, S_FALSE, "")?;

        // A document that is not well formed: the reader is in the
        // Error read state and has no value either.
        let mut bad = Stream::new(b"<a></b>");
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, bad.obj()), S_OK)?;
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), WC_E_ELEMENTMATCH)?;
        let (hr, state) = property(reader, PROP_READ_STATE);
        c.hr(hr, S_OK)?;
        c.eq(state as u64, READ_STATE_ERROR as u64)?;
        chunk(c, reader, 4, S_FALSE, "")?;
        c.eq(u64::from(call!(reader, RELEASE, fn() -> u32,)), 0)
    }
}

// ---------------------------------------------------------------------
// DtdProcessing.
// ---------------------------------------------------------------------

/// What a reader does with a document type declaration. DtdProcessing
/// is Prohibit by default on both systems, and a DOCTYPE is then
/// WC_E_DTDPROHIBITED (`BADS` has that row).
///
/// DtdProcessing_Parse is where the two part company, and the test says
/// so rather than smoothing it over. Windows takes the property (S_OK)
/// and then reads the whole declaration: a DocumentType node (type 10),
/// entities expanded in content, and the attributes an ATTLIST gives
/// their values, IsDefault true -- all measured. gala's scanner reads
/// none of it, so gala's reader refuses the property (E_NOTIMPL,
/// recorded as `xmllite.dll!IXmlReader::SetProperty(DtdProcessing
/// Parse)`) rather than taking it and going on prohibiting DTDs, which
/// would be a reader that says it parses them and does not (ROADMAP
/// OF). Each check below holds on both systems *because* it reads the
/// property back: a reader that took Parse reports Parse and reads the
/// declaration, and one that refused it reports Prohibit and refuses
/// the document.
mod dtd {
    use super::*;

    const DTD_PROHIBIT: isize = 0;
    const DTD_PARSE: isize = 1;
    const E_INVALIDARG: HResult = 0x8007_0057u32 as HResult;
    /// XmlNodeType_DocumentType, which only a reader that parses a DTD
    /// hands out.
    const NODE_DOCUMENT_TYPE: u32 = 10;

    const DOC: &[u8] = b"<!DOCTYPE r [<!ELEMENT r (#PCDATA)>]>\n<r/>\n";

    pub fn check(c: &mut Checks) -> Result<(), u32> {
        let mut reader: Obj = null_mut();
        // SAFETY: a plain call; the IID and the out pointer are ours.
        c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut reader, null_mut()) }, S_OK)?;

        // The default, set again: taken.
        c.hr(
            call!(
                reader,
                SET_PROPERTY,
                fn(u32, isize) -> HResult,
                PROP_DTD_PROCESSING,
                DTD_PROHIBIT
            ),
            S_OK,
        )?;
        // A value that is neither: E_INVALIDARG, and the property is
        // left as it was (measured).
        c.hr(
            call!(reader, SET_PROPERTY, fn(u32, isize) -> HResult, PROP_DTD_PROCESSING, 2),
            E_INVALIDARG,
        )?;
        let (hr, dtd) = property(reader, PROP_DTD_PROCESSING);
        c.hr(hr, S_OK)?;
        c.eq(dtd as u64, DTD_PROHIBIT as u64)?;

        // Parse: taken by Windows, refused by gala, and the property
        // read back says which happened.
        let asked =
            call!(reader, SET_PROPERTY, fn(u32, isize) -> HResult, PROP_DTD_PROCESSING, DTD_PARSE);
        c.ok(asked == S_OK || asked == E_NOTIMPL, asked as u32 as u64)?;
        let parses = asked == S_OK;
        let (hr, dtd) = property(reader, PROP_DTD_PROCESSING);
        c.hr(hr, S_OK)?;
        c.eq(dtd as u64, if parses { DTD_PARSE as u64 } else { DTD_PROHIBIT as u64 })?;

        // And the document: a DocumentType node for the reader that
        // took Parse, WC_E_DTDPROHIBITED for the one that did not.
        let mut input = Stream::new(DOC);
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, input.obj()), S_OK)?;
        let mut ty = 0xdead_beefu32;
        let hr = call!(reader, READ, fn(*mut u32) -> HResult, &mut ty);
        if parses {
            c.hr(hr, S_OK)?;
            c.eq(u64::from(ty), u64::from(NODE_DOCUMENT_TYPE))?;
        } else {
            c.hr(hr, WC_E_DTDPROHIBITED)?;
            let (hr, state) = property(reader, PROP_READ_STATE);
            c.hr(hr, S_OK)?;
            c.eq(state as u64, READ_STATE_ERROR as u64)?;
        }
        c.eq(u64::from(call!(reader, RELEASE, fn() -> u32,)), 0)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(checks) => {
            Line::new()
                .s(NAME.as_bytes())
                .s(b": ok (")
                .dec(u64::from(checks))
                .s(b" checks)\r\n")
                .print();
            0
        }
        Err(n) => n,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}

/// What a reader answers about the node it is on in each of its five
/// read states.
///
/// Word's package reader asks a reader that has its input and has not
/// been read for its node type, its prefix, its namespace, to move to
/// its element and whether that element is empty -- five calls before
/// the first `Read`, and nothing of what it makes of the answers but
/// whether it goes on. `None` is the node type in four of the five
/// states, so the answer that carries the meaning is the HRESULT beside
/// it: S_FALSE on a reader that never had an input and on one that has
/// read to the end, S_OK on one that is Initial or on a node, and a
/// failed read's own error to every later ask. A reader that said
/// S_FALSE while Initial would be telling the program its input had not
/// been taken, which is the one answer a package reader cannot go on
/// from. Every state and every answer here is Windows' own.
mod states {
    use super::*;

    const DOC: &[u8] = b"<a/>";

    /// A document whose error is the one MSO's own round trip produces.
    const BAD: &[u8] = b"<a/>text";

    /// The node type and the HRESULT that says what it means.
    fn node_type(reader: Obj) -> (HResult, u32) {
        let mut ty = 0xffff_ffff_u32;
        let hr = call!(reader, GET_NODE_TYPE, fn(*mut u32) -> HResult, &mut ty);
        (hr, ty)
    }

    fn read_state(reader: Obj) -> isize {
        let mut v = -1_isize;
        call!(reader, GET_PROPERTY, fn(u32, *mut isize) -> HResult, PROP_READ_STATE, &mut v);
        v
    }

    /// The four Word asks beside the node type, which answer the same in
    /// every state with no node: an empty string that is still not a
    /// null pointer, no element to go back to, and not an empty element.
    fn beside(c: &mut Checks, reader: Obj) -> Result<(), u32> {
        let mut p: *const u16 = core::ptr::null();
        let mut len = 0xffff_ffff_u32;
        let get = GET_PREFIX;
        c.hr(call!(reader, get, fn(*mut *const u16, *mut u32) -> HResult, &mut p, &mut len), S_OK)?;
        c.ok(!p.is_null(), 0)?;
        c.text(p, len, "")?;
        let mut p: *const u16 = core::ptr::null();
        let mut len = 0xffff_ffff_u32;
        let get = GET_NAMESPACE_URI;
        c.hr(call!(reader, get, fn(*mut *const u16, *mut u32) -> HResult, &mut p, &mut len), S_OK)?;
        c.ok(!p.is_null(), 0)?;
        c.text(p, len, "")?;
        c.hr(call!(reader, MOVE_TO_ELEMENT, fn() -> HResult,), S_FALSE)?;
        c.eq(u64::from(call!(reader, IS_EMPTY_ELEMENT, fn() -> i32,) as u32), 0)
    }

    pub fn check(c: &mut Checks) -> Result<(), u32> {
        let mut reader: Obj = null_mut();
        // SAFETY: out pointers we own, and no malloc of our own.
        c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut reader, null_mut()) }, S_OK)?;

        // Closed: no input was ever given, and None is the reader saying
        // it is not on a node.
        c.eq(read_state(reader) as u64, READ_STATE_CLOSED as u64)?;
        let (hr, ty) = node_type(reader);
        c.hr(hr, S_FALSE)?;
        c.eq(u64::from(ty), u64::from(NODE_NONE))?;
        beside(c, reader)?;

        // Initial: the input is taken and nothing read yet. This is the
        // state Word's package reader asks in, and S_OK is the answer.
        let mut stream = Stream::new(DOC);
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, stream.obj()), S_OK)?;
        c.eq(read_state(reader) as u64, READ_STATE_INITIAL as u64)?;
        let (hr, ty) = node_type(reader);
        c.hr(hr, S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_NONE))?;
        beside(c, reader)?;

        // Interactive: on the one element the document has.
        let mut ty = 0u32;
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut ty), S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_ELEMENT))?;
        c.eq(read_state(reader) as u64, READ_STATE_INTERACTIVE as u64)?;
        let (hr, ty) = node_type(reader);
        c.hr(hr, S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_ELEMENT))?;

        // EndOfFile: read out, and None means not on a node again.
        let mut out = 0u32;
        c.hr(call!(reader, READ, fn(*mut u32) -> HResult, &mut out), S_FALSE)?;
        c.eq(read_state(reader) as u64, READ_STATE_END_OF_FILE as u64)?;
        let (hr, ty) = node_type(reader);
        c.hr(hr, S_FALSE)?;
        c.eq(u64::from(ty), u64::from(NODE_NONE))?;
        beside(c, reader)?;

        // Initial again: the input given up with SetInput(NULL) leaves a
        // reader with nothing to read that is not Closed, and the end it
        // had reached goes with the input -- S_OK, not S_FALSE.
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, null_mut()), S_OK)?;
        c.eq(read_state(reader) as u64, READ_STATE_INITIAL as u64)?;
        let (hr, ty) = node_type(reader);
        c.hr(hr, S_OK)?;
        c.eq(u64::from(ty), u64::from(NODE_NONE))?;
        beside(c, reader)?;
        c.eq(u64::from(call!(reader, RELEASE, fn() -> u32,)), 0)?;

        // Error: text after the root element, read until it fails. The
        // reader keeps that error and answers it to every later ask, so
        // a program that asks after the failure still learns of it.
        let mut reader: Obj = null_mut();
        // SAFETY: out pointers we own, and no malloc of our own.
        c.hr(unsafe { CreateXmlReader(&IID_IXML_READER, &mut reader, null_mut()) }, S_OK)?;
        let mut bad = Stream::new(BAD);
        c.hr(call!(reader, SET_INPUT, fn(Obj) -> HResult, bad.obj()), S_OK)?;
        loop {
            let mut ty = 0u32;
            let hr = call!(reader, READ, fn(*mut u32) -> HResult, &mut ty);
            if hr != S_OK {
                c.hr(hr, WC_E_SYNTAX)?;
                break;
            }
        }
        c.eq(read_state(reader) as u64, READ_STATE_ERROR as u64)?;
        let (hr, ty) = node_type(reader);
        c.hr(hr, WC_E_SYNTAX)?;
        c.eq(u64::from(ty), u64::from(NODE_NONE))?;
        beside(c, reader)?;
        c.eq(u64::from(call!(reader, RELEASE, fn() -> u32,)), 0)
    }
}
