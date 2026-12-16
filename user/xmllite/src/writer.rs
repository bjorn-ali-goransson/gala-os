//! `CreateXmlWriter` and `IXmlWriter`: a document written out, byte for
//! byte as Windows' writer writes it.
//!
//! Everything here is measured in `user/xmllite_test` (its `writer`
//! module writes twenty-six documents and reads the bytes back), so
//! what follows is the contract and not a reading of the standard:
//!
//! - nothing reaches the output stream until it is asked for. Flush
//!   hands over what there is; Release hands over what there is after
//!   closing every element still open -- and a writer whose last call
//!   killed it keeps the unfinished document it had, closing nothing;
//! - WriteEndDocument closes the open elements and writes nothing
//!   itself, so a program that ends a document and never flushes gets
//!   the same bytes from Release;
//! - the declaration is written at the first call that produces bytes,
//!   with the standalone a *successful* WriteStartDocument asked for.
//!   That is what a fragment shows: it has no document to start, and
//!   the declaration still comes out when it was not omitted;
//! - a call that is out of place *and* has no output is answered for
//!   the place first;
//! - a refusal that says the call does not belong where the document
//!   now is (an attribute with no start tag open, a processing
//!   instruction named `xml`, a second root element, a second
//!   WriteStartDocument, a doctype after the root) kills the writer:
//!   every write after it answers that same code while Flush still
//!   answers S_OK, and only a new output revives it. A refusal about
//!   the call's own arguments (a bad name, an undeclared namespace, a
//!   duplicate attribute, text at the top of a document) does not;
//! - the encoding is the output's and not the writer's. A plain
//!   stream is written UTF-8 and declared as such; an
//!   `IXmlWriterOutput` (`output`) decides what the declaration says,
//!   whether a byte order mark leads the stream, which characters
//!   become references and which character kills the encoder -- the
//!   one it cannot write where no reference is allowed, after which
//!   the hand-over that meets it answers E_FAIL and writes nothing,
//!   the next hand-over writes the prefix the encoder did take, and
//!   nothing reaches that stream again. An encoding gala does not know
//!   leaves every write MX_E_ENCODING while Flush still answers S_OK;
//! - a start tag's namespace declarations are not written where they
//!   are called for. The attributes the program writes into the tag
//!   come first, and every `xmlns` the tag needed follows them: the
//!   ones its attributes' namespaces needed, in the order they were
//!   needed, and the element's own last of all. An `xmlns` attribute
//!   the program writes itself is an attribute and keeps its place. A
//!   program that writes a document and reads it back gets its
//!   attributes in that order, which is what `xmllite_test`'s
//!   `round_trip` holds the two halves of the library to;
//! - it is writing that locks the properties, not SetOutput:
//!   SetProperty answers E_ACCESSDENIED from the first byte on, and a
//!   locked property is still read back.
//!
//! WriteAttributes, WriteNode and WriteNodeShallow copy from an
//! `IXmlReader` the caller hands over, which may be any implementation
//! of the interface, so the copy drives it through its own vtable. What
//! they write is the writer's own serialization of what the reader
//! read, not the bytes it read (the declaration carries the writer's
//! encoding name, and an empty element is written as the writer writes
//! one), and the code says where the reader ended up: S_FALSE when the
//! copy read to the end of the document, S_OK when there is more.
//!
//! Limits, each recorded in the ledger when a program meets it: a copy
//! stops at a node type it cannot write (a doctype, whose identifiers
//! and internal subset a reader hands over in pieces no measurement
//! covers), the MultiLanguage property is not acted on (the encoding
//! comes from the output and from nowhere else), and a doctype with a
//! public identifier and no system identifier is a shape no measurement
//! covers.
//!
//! Indenting is measured for elements; where a document holds character
//! data, a CDATA section or white space, which never stand on a line of
//! their own, the element around them is left as it is (ROADMAP OF).

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::output::{Encoding, Says, taken};
use crate::{
    E_ACCESSDENIED, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_OUTOFMEMORY, Guid, HResult,
    IID_ISEQUENTIAL_STREAM, IID_ISTREAM, IID_IUNKNOWN, LEDGER_OTHER, LEDGER_REACHED,
    LEDGER_UNSUPPORTED, Obj, S_FALSE, S_OK, VTable, add_ref_of, data1, free_box, guid, put,
    record_head, record_kind, release_of, text, try_box,
};

/// `IXmlWriter` (xmllite.idl).
const IID_IXML_WRITER: Guid =
    guid(0x7279_fc88, 0x709d, 0x4095, [0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30]);

// The writer's own codes (xmllite.h), which the reader does not use.
const E_UNEXPECTED: HResult = 0x8000_ffffu32 as HResult;
const E_FAIL: HResult = 0x8000_4005u32 as HResult;
/// The encoding is one XmlLite cannot write: what every write through
/// such an output answers (measured).
const MX_E_ENCODING: HResult = 0xc00c_ee02u32 as HResult;
const WR_E_NONWHITESPACE: HResult = 0xc00c_ef01u32 as HResult;
const WR_E_NSPREFIXDECLARED: HResult = 0xc00c_ef02u32 as HResult;
const WR_E_NSPREFIXWITHEMPTYNSURI: HResult = 0xc00c_ef03u32 as HResult;
const WR_E_DUPLICATEATTRIBUTE: HResult = 0xc00c_ef04u32 as HResult;
const WR_E_NAMESPACEUNDECLARED: HResult = 0xc00c_ef09u32 as HResult;
const WR_E_INVALIDXMLSPACE: HResult = 0xc00c_ef0au32 as HResult;
const WR_E_INVALIDACTION: HResult = 0xc00c_ef0bu32 as HResult;
const WC_E_XMLCHARACTER: HResult = 0xc00c_ee2bu32 as HResult;
const WC_E_NAMECHARACTER: HResult = 0xc00c_ee2cu32 as HResult;

// XmlWriterProperty, as the properties are kept: the value a program
// set is the value it reads back, whatever it was.
const PROP_MULTI_LANGUAGE: usize = 0;
const PROP_INDENT: usize = 1;
const PROP_BYTE_ORDER_MARK: usize = 2;
const PROP_OMIT_XML_DECLARATION: usize = 3;
const PROP_CONFORMANCE_LEVEL: usize = 4;
/// A property that is not documented and reads 0; the enumeration ends
/// here, and everything past it is E_NOTIMPL both ways (measured).
const PROP_UNDOCUMENTED: usize = 5;
const PROPS: usize = 6;

/// XmlConformanceLevel: Fragment allows as many root elements as a
/// program likes, and text outside them. Auto is taken and kept like
/// the other two, and a writer writes a document either way.
const LEVEL_AUTO: isize = 0;
const LEVEL_FRAGMENT: isize = 1;
const LEVEL_DOCUMENT: isize = 2;

// XmlStandalone.
/// What WriteStartDocument takes for a declaration with no standalone.
const STANDALONE_OMIT: u32 = 0;
const STANDALONE_YES: u32 = 1;
const STANDALONE_NO: u32 = 2;

// ---------------------------------------------------------------------
// Names, as XML spells them.
// ---------------------------------------------------------------------

/// An XML name's first character. The letter classes are `char`'s own
/// (gala's scanner reads names the same way).
fn name_start(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}

/// A character inside an XML name.
fn name_char(c: char) -> bool {
    c == '_' || c == '-' || c == '.' || c == '\u{b7}' || c.is_alphanumeric()
}

/// A name with no prefix in it: an element's or an attribute's local
/// name, a prefix, an entity's name.
fn ncname(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(name_start) && cs.all(name_char)
}

/// A name that may carry a prefix: WriteName's argument and a doctype's
/// name.
fn prefixed_name(s: &str) -> bool {
    match s.split_once(':') {
        Some((prefix, local)) => ncname(prefix) && ncname(local),
        None => ncname(s),
    }
}

/// An Nmtoken, which may start with any name character.
fn nmtoken(s: &str) -> bool {
    !s.is_empty() && s.chars().all(name_char)
}

/// A character that may stand in a document at all (XML 1.0), which is
/// what WriteCharEntity takes.
fn xml_char(c: u32) -> bool {
    c == 0x9
        || c == 0xa
        || c == 0xd
        || (0x20..=0xd7ff).contains(&c)
        || (0xe000..=0xfffd).contains(&c)
}

/// The caller's string: Ok(None) for NULL, and E_OUTOFMEMORY when there
/// is no room to hold it.
fn arg(s: *const u16) -> Result<Option<String>, HResult> {
    if s.is_null() {
        return Ok(None);
    }
    text(s).map(Some).ok_or(E_OUTOFMEMORY)
}

/// The caller's `n` characters, which is how WriteChars and
/// WriteRawChars hand text over (no terminator).
fn arg_n(s: *const u16, n: u32) -> Result<Option<String>, HResult> {
    if s.is_null() {
        return Ok(None);
    }
    let n = n as usize;
    // SAFETY: the caller's buffer of n characters.
    let units = unsafe { core::slice::from_raw_parts(s, n) };
    let mut out = String::new();
    if out.try_reserve(n).is_err() {
        return Err(E_OUTOFMEMORY);
    }
    for c in char::decode_utf16(units.iter().copied()) {
        out.push(c.unwrap_or('\u{fffd}'));
    }
    Ok(Some(out))
}

/// A copy of `s`, or None when there is no room for it.
fn owned(s: &str) -> Option<String> {
    let mut o = String::new();
    o.try_reserve(s.len()).ok()?;
    o.push_str(s);
    Some(o)
}

/// `prefix:local`, or None when there is no room for it.
fn join(prefix: &str, local: &str) -> Option<String> {
    let mut s = String::new();
    s.try_reserve(prefix.len() + 1 + local.len()).ok()?;
    s.push_str(prefix);
    s.push(':');
    s.push_str(local);
    Some(s)
}

// ---------------------------------------------------------------------
// The output stream.
// ---------------------------------------------------------------------

/// The output as a stream to write to: IStream, or ISequentialStream for
/// one that is no more than that -- either alone is enough, measured.
/// The reference the QueryInterface gives is kept until the output is
/// given up. The bool says whether it answered as an IStream, which has
/// Commit where ISequentialStream has nothing at that slot.
fn stream_of(output: Obj) -> Result<(Obj, bool), HResult> {
    for (iid, committable) in [(&IID_ISTREAM, true), (&IID_ISEQUENTIAL_STREAM, false)] {
        let mut out: Obj = core::ptr::null_mut();
        // SAFETY: slot 0 of a COM object's vtable is QueryInterface, and
        // the IID and the output are ours.
        let hr = unsafe {
            let vtable = *(output as *const *const usize);
            let f: extern "system" fn(Obj, *const Guid, *mut Obj) -> HResult =
                core::mem::transmute(*vtable);
            f(output, iid, &mut out)
        };
        if hr >= 0 && !out.is_null() {
            return Ok((out, committable));
        }
    }
    // Neither a stream nor the stream inside an output: there is
    // nowhere for the document to go. Every write answers
    // E_UNEXPECTED, and Flush answers S_OK (measured).
    record_kind(b"IXmlWriter::SetOutput(not a stream)", LEDGER_UNSUPPORTED, 0);
    Err(E_NOINTERFACE)
}

// ---------------------------------------------------------------------
// The object.
// ---------------------------------------------------------------------

/// An element the writer is inside.
struct Open {
    /// The qualified name as it was written, which the end tag repeats.
    name: String,
    /// How many namespace declarations this element added, to drop when
    /// it ends.
    scopes: usize,
    /// Character data has been written into it, so its end tag stays
    /// where it is when indenting.
    mixed: bool,
    /// A node has been written inside it, so its end tag goes on a line
    /// of its own when indenting.
    children: bool,
}

/// The writer object: its vtable, its references, the output it writes
/// to and where it has got to in the document.
#[repr(C)]
struct Writer {
    vtable: *const (),
    refs: AtomicU32,
    /// The stream SetOutput took, with one reference of ours.
    out: Obj,
    /// That stream answered as an IStream, so it has Commit.
    committable: bool,
    /// What is written and not handed over yet, as the document's
    /// own text in UTF-8: the encoding is applied on the way to the
    /// stream, not here.
    buf: Vec<u8>,
    /// The encoding the output asked for, which the declaration says
    /// and the hand-over writes in.
    enc: Encoding,
    /// That encoding's name, as the declaration says it.
    says: Says,
    /// Encoded bytes the stream is owed: what a hand-over could not
    /// pay, which is the byte order mark before the first bytes it
    /// belongs in front of, and the prefix a dying encoder got through
    /// before the character that killed it.
    kept: Vec<u8>,
    /// The mark is still to lead the stream: the output was set and
    /// its encoding has one. Whether it is written is the property's
    /// value where the first bytes are encoded and not here, so that a
    /// program which sets ByteOrderMark after the output -- the order
    /// Word's package writer uses -- is answered by the value it set
    /// (measured; `mark_when_set`).
    mark_due: bool,
    /// The encoder met a character the encoding has no byte for: this
    /// stream gets what is owed and nothing after it (measured).
    enc_dead: bool,
    /// A buffer that would not grow, which the call in progress answers
    /// with E_OUTOFMEMORY.
    oom: bool,
    /// XmlWriterProperty, by its own number. Property 2 is
    /// ByteOrderMark, which a wide encoding acts on at SetOutput and
    /// every other encoding has nothing to write for (measured).
    props: [isize; PROPS],
    /// Bytes have been produced, which locks the properties.
    begun: bool,
    /// The second reference on the MultiLanguage object, which Windows'
    /// writer takes when it starts writing and gives back when it is
    /// released -- two references on an object it never asks anything
    /// (measured).
    writing: bool,
    /// The code every write answers until a new output revives the
    /// writer (S_OK while it is alive).
    dead: HResult,
    /// The declaration has reached the stream, which is what settles
    /// the start of the document where the call itself was refused: a
    /// declaration left out settles nothing, so the call that failed
    /// for want of an output fails the same way again (measured).
    declared: bool,
    /// WriteStartDocument has been answered, so another is refused.
    started: bool,
    /// XmlStandalone, as WriteStartDocument asked for it.
    standalone: u32,
    /// A doctype has been written.
    dtd: bool,
    /// A root element has been written (a document allows one).
    rooted: bool,
    /// WriteEndDocument has answered, so another is refused.
    ended: bool,
    /// The elements that are open, outermost first.
    open: Vec<Open>,
    /// A start tag whose `>` is still to come.
    in_tag: bool,
    /// The attribute names written into that tag, for a duplicate.
    attrs: Vec<String>,
    /// The namespace declarations in scope, as (prefix, uri); the
    /// default namespace has an empty prefix.
    scope: Vec<(String, String)>,
    /// A declaration an attribute needed, to write at the end of the
    /// start tag (measured: that is where it goes).
    pending: Vec<u8>,
    /// What the open start tag declares for itself (the namespace its
    /// own name is in), as prefix and namespace: a program that writes
    /// that very declaration as an attribute writes this one, and it is
    /// not written again at the end of the tag (measured).
    own_declares: Option<(String, String)>,
    /// The declaration the element of the start tag now open needed
    /// for its own name, which goes after every one its attributes
    /// needed (measured).
    own: Vec<u8>,
}

impl Writer {
    fn new() -> Self {
        Writer {
            vtable: &WRITER_VTABLE as *const VTable<32> as *const (),
            refs: AtomicU32::new(1),
            out: core::ptr::null_mut(),
            committable: false,
            buf: Vec::new(),
            enc: Encoding::Utf8,
            says: Says::new("UTF-8"),
            kept: Vec::new(),
            mark_due: false,
            enc_dead: false,
            oom: false,
            props: [0, 0, 1, 0, LEVEL_DOCUMENT, 0],
            begun: false,
            writing: false,
            dead: S_OK,
            declared: false,
            started: false,
            standalone: 0,
            dtd: false,
            rooted: false,
            ended: false,
            open: Vec::new(),
            in_tag: false,
            attrs: Vec::new(),
            scope: Vec::new(),
            pending: Vec::new(),
            own_declares: None,
            own: Vec::new(),
        }
    }

    /// Back to a writer with nothing written, which a new output does:
    /// the properties stay (they are the writer's), everything a
    /// document left behind goes.
    fn reset(&mut self) {
        self.buf = Vec::new();
        self.enc = Encoding::Utf8;
        self.says = Says::new("UTF-8");
        self.kept = Vec::new();
        self.mark_due = false;
        self.enc_dead = false;
        self.oom = false;
        self.begun = false;
        self.dead = S_OK;
        self.declared = false;
        self.started = false;
        self.standalone = 0;
        self.dtd = false;
        self.rooted = false;
        self.ended = false;
        self.open = Vec::new();
        self.in_tag = false;
        self.attrs = Vec::new();
        self.scope = Vec::new();
        self.pending = Vec::new();
        self.own = Vec::new();
    }

    fn indenting(&self) -> bool {
        self.props[PROP_INDENT] != 0
    }

    fn omitting(&self) -> bool {
        self.props[PROP_OMIT_XML_DECLARATION] != 0
    }

    fn fragment(&self) -> bool {
        self.props[PROP_CONFORMANCE_LEVEL] == LEVEL_FRAGMENT
    }

    /// Writing has begun: the moment the properties lock, and the
    /// moment the second reference on the MultiLanguage object is taken
    /// (measured). A writer revived by another output does not take a
    /// third.
    fn writing(&mut self) {
        if self.writing {
            return;
        }
        self.writing = true;
        add_ref_of(self.props[PROP_MULTI_LANGUAGE] as Obj);
    }

    // -----------------------------------------------------------------
    // Bytes.
    // -----------------------------------------------------------------

    /// Appends to what is not handed over yet.
    fn emit(&mut self, bytes: &[u8]) {
        if self.buf.try_reserve(bytes.len()).is_err() {
            self.oom = true;
            return;
        }
        self.buf.extend_from_slice(bytes);
        self.begun = true;
        self.writing();
    }

    fn emit_char(&mut self, c: char) {
        let mut b = [0u8; 4];
        let n = c.encode_utf8(&mut b).len();
        self.emit(&b[..n]);
    }

    /// A character reference, `&#x` and the code point in upper-case
    /// hexadecimal with no leading zeros (measured).
    fn emit_reference(&mut self, code: u32) {
        self.emit(b"&#x");
        let mut digits = [0u8; 8];
        let mut n = 0;
        let mut v = code;
        loop {
            digits[n] = b"0123456789ABCDEF"[(v & 0xf) as usize];
            n += 1;
            v >>= 4;
            if v == 0 {
                break;
            }
        }
        digits[..n].reverse();
        self.emit(&digits[..n]);
        self.emit(b";");
    }

    /// An attribute's value: `<`, `&` and `"` by name, a line end or a
    /// tab by reference, and `>` and `'` as they are (measured).
    fn emit_attr_value(&mut self, s: &str) {
        for c in s.chars() {
            match c {
                '<' => self.emit(b"&lt;"),
                '&' => self.emit(b"&amp;"),
                '"' => self.emit(b"&quot;"),
                '\t' => self.emit(b"&#x9;"),
                '\n' => self.emit(b"&#xA;"),
                '\r' => self.emit(b"&#xD;"),
                _ => self.emit_representable(c),
            }
        }
    }

    /// Character data: `<`, `&` and `>` by name, every line end as
    /// CRLF, and `"`, `'` and a tab as they are (measured).
    fn emit_text(&mut self, s: &str) {
        let mut cs = s.chars().peekable();
        while let Some(c) = cs.next() {
            match c {
                '<' => self.emit(b"&lt;"),
                '&' => self.emit(b"&amp;"),
                '>' => self.emit(b"&gt;"),
                '\r' => {
                    if cs.peek() == Some(&'\n') {
                        cs.next();
                    }
                    self.emit(b"\r\n");
                }
                '\n' => self.emit(b"\r\n"),
                _ => self.emit_representable(c),
            }
        }
    }

    /// A character where a reference is allowed: itself, or an upper-
    /// case hexadecimal reference when the encoding has no byte for it
    /// (measured). Everywhere else -- a name, raw text, a comment, a
    /// CDATA section, a processing instruction -- the character goes in
    /// as it is and kills the encoder at the hand-over.
    fn emit_representable(&mut self, c: char) {
        if self.enc.has(c) {
            self.emit_char(c);
        } else {
            self.emit_reference(c as u32);
        }
    }

    /// The XML declaration, which WriteStartDocument writes and no
    /// other call does: an element, a comment or a doctype written
    /// without a document started gets none (measured).
    fn declaration(&mut self) {
        if self.declared || self.omitting() {
            return;
        }
        self.declared = true;
        let says = self.says;
        self.emit(b"<?xml version=\"1.0\" encoding=\"");
        self.emit(says.as_bytes());
        self.emit(b"\"");
        match self.standalone {
            STANDALONE_YES => self.emit(b" standalone=\"yes\""),
            STANDALONE_NO => self.emit(b" standalone=\"no\""),
            _ => {}
        }
        self.emit(b"?>");
    }

    /// CRLF and two spaces a level before a node that stands on a line
    /// of its own: when Indent is on, something is written already and
    /// the element around it holds no character data.
    fn indent_at(&mut self, depth: usize) {
        if !self.indenting() || !self.begun {
            return;
        }
        if self.open.last().is_some_and(|e| e.mixed) {
            return;
        }
        self.emit(b"\r\n");
        for _ in 0..depth {
            self.emit(b"  ");
        }
    }

    /// The namespace a prefix stands for here, innermost declaration
    /// first.
    fn uri_of(&self, prefix: &str) -> Option<&str> {
        self.scope.iter().rev().find(|(p, _)| p == prefix).map(|(_, u)| u.as_str())
    }

    /// A prefix that stands for `uri` here (never the default
    /// namespace, which an attribute cannot use).
    fn prefix_of(&self, uri: &str) -> Option<&str> {
        self.scope.iter().rev().find(|(p, u)| !p.is_empty() && u == uri).map(|(p, _)| p.as_str())
    }

    /// Remembers a declaration for the element now open.
    fn declared_here(&mut self, prefix: &str, uri: &str) -> bool {
        let (Some(p), Some(u)) = (owned(prefix), owned(uri)) else {
            return false;
        };
        if self.scope.try_reserve(1).is_err() {
            return false;
        }
        self.scope.push((p, u));
        if let Some(e) = self.open.last_mut() {
            e.scopes += 1;
        }
        true
    }

    /// Appends a declaration to bytes kept aside rather than written
    /// into the tag, which is where every declaration a start tag
    /// needs waits until the program has written its attributes
    /// (measured): [`emit`](Self::emit) writes into the buffer, so the
    /// buffer is lent to those bytes for the length of the call.
    fn declare_aside(&mut self, mut bytes: Vec<u8>, prefix: &str, uri: &str) -> Vec<u8> {
        core::mem::swap(&mut self.buf, &mut bytes);
        self.emit_declaration(prefix, uri);
        core::mem::swap(&mut self.buf, &mut bytes);
        bytes
    }

    /// ` xmlns="uri"` or ` xmlns:prefix="uri"`, where the buffer is.
    fn emit_declaration(&mut self, prefix: &str, uri: &str) {
        if prefix.is_empty() {
            self.emit(b" xmlns=\"");
        } else {
            self.emit(b" xmlns:");
            self.emit(prefix.as_bytes());
            self.emit(b"=\"");
        }
        self.emit_attr_value(uri);
        self.emit(b"\"");
    }

    /// A prefix for an attribute's namespace that nothing declares:
    /// `p` and one more than the prefixes in scope (measured, `p1`
    /// where nothing is declared and `p2` beside one that is).
    fn invented_prefix(&self) -> Option<String> {
        let n = self.scope.iter().filter(|(p, _)| !p.is_empty()).count() + 1;
        let mut s = String::new();
        s.try_reserve(8).ok()?;
        s.push('p');
        // n is small; its decimal digits, most significant first.
        let mut place = 1;
        while place * 10 <= n {
            place *= 10;
        }
        let mut left = n;
        while place > 0 {
            s.push((b'0' + (left / place) as u8) as char);
            left %= place;
            place /= 10;
        }
        Some(s)
    }

    /// Every declaration the start tag now open needs, at its end:
    /// the ones its attributes' namespaces needed, in the order they
    /// were needed, and the element's own last of all (measured).
    fn emit_declarations(&mut self) {
        let pending = core::mem::take(&mut self.pending);
        self.emit(&pending);
        let own = core::mem::take(&mut self.own);
        self.emit(&own);
    }

    /// The `>` that ends a start tag, with the declarations it needs
    /// (see [`emit_declarations`](Self::emit_declarations)).
    fn finish_tag(&mut self) {
        if !self.in_tag {
            return;
        }
        self.in_tag = false;
        self.emit_declarations();
        self.emit(b">");
    }

    /// The element that is open, closed: ` />` while its start tag is
    /// still open, `</name>` otherwise.
    fn close_element(&mut self) {
        let Some(e) = self.open.pop() else {
            return;
        };
        self.scope.truncate(self.scope.len().saturating_sub(e.scopes));
        if self.in_tag {
            self.in_tag = false;
            self.emit_declarations();
            self.emit(b" />");
        } else {
            if e.children && !e.mixed {
                let depth = self.open.len();
                self.indent_at(depth);
            }
            self.emit(b"</");
            self.emit(e.name.as_bytes());
            self.emit(b">");
        }
    }

    /// Every element still open, closed: what WriteEndDocument does,
    /// and Release after it on a writer that is still alive.
    fn close_all(&mut self) {
        if self.dead != S_OK {
            return;
        }
        while !self.open.is_empty() {
            self.close_element();
        }
    }

    /// A node is being written inside the element that is open: its
    /// start tag ends here, and it has a child now.
    fn open_content(&mut self, character_data: bool) {
        self.finish_tag();
        if let Some(e) = self.open.last_mut() {
            if character_data {
                e.mixed = true;
            } else {
                e.children = true;
            }
        }
    }

    // -----------------------------------------------------------------
    // What a call answers before it looks at its arguments.
    // -----------------------------------------------------------------

    /// The code that killed the writer, or S_OK.
    fn alive(&self) -> HResult {
        self.dead
    }

    /// A refusal that says the call does not belong where the document
    /// now is: the writer keeps it and answers it for every write
    /// after.
    fn poison(&mut self, hr: HResult) -> HResult {
        self.dead = hr;
        hr
    }

    /// Where character data may go: inside an element, or anywhere in a
    /// fragment. A document's top level takes white space only.
    fn text_place(&self) -> HResult {
        if self.open.is_empty() && !self.fragment() { WR_E_INVALIDACTION } else { S_OK }
    }

    /// E_OUTOFMEMORY when the buffer would not grow, S_OK otherwise.
    fn written(&self) -> HResult {
        if self.oom { E_OUTOFMEMORY } else { S_OK }
    }

    // -----------------------------------------------------------------
    // The stream.
    // -----------------------------------------------------------------

    /// What is written, in the encoding of the output it is going to,
    /// appended to what the stream is owed: S_OK, E_FAIL for the
    /// character that kills the encoder, or E_OUTOFMEMORY. A dead
    /// encoder encodes nothing more.
    fn encode(&mut self) -> HResult {
        let buf = core::mem::take(&mut self.buf);
        if self.enc_dead || buf.is_empty() {
            return S_OK;
        }
        if self.mark_due {
            // The property decides here, where the first bytes are
            // encoded, and not at SetOutput: Windows takes
            // ByteOrderMark after the output as well as before it (S_OK
            // until something is written, E_ACCESSDENIED after), and
            // writes the mark or not by the value it last took. A
            // writer that decided at SetOutput wrote a mark Word's
            // package writer had turned off two calls later, which is
            // two bytes the program never asked for in front of every
            // part it writes (ROADMAP OF).
            self.mark_due = false;
            if self.props[PROP_BYTE_ORDER_MARK] != 0 {
                let mark = self.enc.mark();
                if self.kept.try_reserve(mark.len()).is_err() {
                    self.oom = true;
                    return E_OUTOFMEMORY;
                }
                self.kept.extend_from_slice(mark);
            }
        }
        let Ok(text) = core::str::from_utf8(&buf) else {
            // Nothing the writer emits is anything but UTF-8, so this
            // is the writer being wrong and not the document.
            record_kind(b"IXmlWriter::Flush(buffer is not UTF-8)", LEDGER_OTHER, 0);
            return E_UNEXPECTED;
        };
        for c in text.chars() {
            if !self.enc.has(c) {
                // The end of this encoder: what it encoded before the
                // character stays owed and goes out at the next
                // hand-over, and nothing reaches the stream after it
                // (measured).
                self.enc_dead = true;
                record_head(
                    "IXmlWriter::Flush(the encoding has no",
                    self.says.as_str(),
                    LEDGER_OTHER,
                    u64::from(c),
                );
                return E_FAIL;
            }
            if !self.enc.push(c, &mut self.kept) {
                self.oom = true;
                return E_OUTOFMEMORY;
            }
        }
        S_OK
    }

    /// Hands the bytes over: Write, and Commit for a stream that has
    /// one. Nothing written and nothing owed is nothing to hand over.
    fn hand_over(&mut self) -> HResult {
        if self.out.is_null() || (self.buf.is_empty() && self.kept.is_empty()) {
            return S_OK;
        }
        let hr = self.encode();
        if hr != S_OK {
            return hr;
        }
        if self.kept.is_empty() {
            return S_OK;
        }
        let mut wrote: u32 = 0;
        // SAFETY: slot 4 is ISequentialStream::Write (IStream's too);
        // the buffer and the count are ours.
        let hr = unsafe {
            let vtable = *(self.out as *const *const usize);
            let f: extern "system" fn(Obj, *const u8, u32, *mut u32) -> HResult =
                core::mem::transmute(*vtable.add(4));
            f(self.out, self.kept.as_ptr(), self.kept.len() as u32, &mut wrote)
        };
        let handed = self.kept.len() as u64;
        self.kept.clear();
        if hr < 0 {
            record_kind(b"IXmlWriter::Flush(stream write)", LEDGER_OTHER, hr as u32 as u64);
            return hr;
        }
        // Not a gap: what a program actually got out of the writer, so a
        // run that ends elsewhere still says a document was written and
        // how long it was.
        record_kind(b"IXmlWriter hands its bytes over", LEDGER_REACHED, handed);
        if self.committable {
            // SAFETY: slot 8 is IStream::Commit, which the output
            // answered QueryInterface for.
            unsafe {
                let vtable = *(self.out as *const *const usize);
                let f: extern "system" fn(Obj, u32) -> HResult =
                    core::mem::transmute(*vtable.add(8));
                f(self.out, 0)
            };
        }
        S_OK
    }

    /// Gives the output back, which SetOutput and the last Release do.
    fn drop_output(&mut self) {
        if self.out.is_null() {
            return;
        }
        if self.enc_dead && !self.kept.is_empty() {
            // What a dead encoder owes the stream it is leaving: the
            // prefix it got through, which is what the old stream
            // holds after a SetOutput that revives the writer
            // (measured).
            self.hand_over();
        }
        let out = core::mem::replace(&mut self.out, core::ptr::null_mut());
        self.committable = false;
        // SAFETY: slot 2 is IUnknown::Release, and the reference is the
        // one our QueryInterface took.
        unsafe {
            let vtable = *(out as *const *const usize);
            let f: extern "system" fn(Obj) -> u32 = core::mem::transmute(*vtable.add(2));
            f(out)
        };
    }

    // -----------------------------------------------------------------
    // The writes.
    // -----------------------------------------------------------------

    fn start_document(&mut self, standalone: u32) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        // A document is started once, and before anything else is
        // written: a second call kills the writer -- but in a fragment
        // the call is refused and the writer lives, because there the
        // call was never going to be answered (measured).
        if self.started || self.declared || self.begun {
            if self.fragment() {
                return WR_E_INVALIDACTION;
            }
            return self.poison(WR_E_INVALIDACTION);
        }
        // This is the call the declaration belongs to, and it is
        // written before the level is looked at: a fragment gets the
        // declaration on its stream and the refusal for an answer. So
        // a declaration with nowhere to go is what the answer is about
        // where there is no output, and a fragment that writes no
        // declaration is refused for being one (measured).
        self.standalone = standalone;
        if !self.omitting() && self.out.is_null() {
            return E_UNEXPECTED;
        }
        self.declaration();
        if self.fragment() {
            return WR_E_INVALIDACTION;
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        self.started = true;
        // A document started with its declaration left out writes no
        // byte, and still begins the writing.
        self.writing();
        S_OK
    }

    fn start_element(
        &mut self,
        prefix: Option<&str>,
        local: Option<&str>,
        uri: Option<&str>,
    ) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        // A document has one root element.
        if !self.fragment() && self.open.is_empty() && self.rooted {
            return self.poison(WR_E_INVALIDACTION);
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        let Some(local) = local.filter(|s| !s.is_empty()) else {
            return E_INVALIDARG;
        };
        if !ncname(local) {
            return WC_E_NAMECHARACTER;
        }
        let prefix = prefix.filter(|s| !s.is_empty());
        if prefix.is_some_and(|p| !ncname(p)) {
            return WC_E_NAMECHARACTER;
        }
        let uri = uri.filter(|s| !s.is_empty());
        // The name as it will be written, and the declaration it needs.
        let (name, declare) = match (prefix, uri) {
            (Some(p), Some(u)) => {
                let known = self.uri_of(p) == Some(u);
                (join(p, local), if known { None } else { Some(u) })
            }
            (Some(p), None) => {
                // A prefix with no namespace, and none in scope for it.
                if self.uri_of(p).is_none() {
                    return WR_E_NSPREFIXWITHEMPTYNSURI;
                }
                (join(p, local), None)
            }
            (None, Some(u)) => {
                let known = self.uri_of("") == Some(u);
                (owned(local), if known { None } else { Some(u) })
            }
            (None, None) => (owned(local), None),
        };
        let Some(name) = name else {
            return E_OUTOFMEMORY;
        };
        if self.open.try_reserve(1).is_err() {
            return E_OUTOFMEMORY;
        }
        if self.open.is_empty() {
            self.rooted = true;
        }
        self.open_content(false);
        let depth = self.open.len();
        self.indent_at(depth);
        self.emit(b"<");
        self.emit(name.as_bytes());
        self.open.push(Open { name, scopes: 0, mixed: false, children: false });
        self.in_tag = true;
        self.attrs = Vec::new();
        self.pending = Vec::new();
        self.own = Vec::new();
        self.own_declares = None;
        if let Some(u) = declare {
            let p = prefix.unwrap_or("");
            let bytes = core::mem::take(&mut self.own);
            self.own = self.declare_aside(bytes, p, u);
            if !self.declared_here(p, u) {
                return E_OUTOFMEMORY;
            }
            let (Some(kp), Some(ku)) = (owned(p), owned(u)) else {
                return E_OUTOFMEMORY;
            };
            self.own_declares = Some((kp, ku));
        }
        self.written()
    }

    fn attribute(
        &mut self,
        prefix: Option<&str>,
        local: Option<&str>,
        uri: Option<&str>,
        value: Option<&str>,
    ) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        // An attribute wants a start tag that is still open, and asking
        // for one anywhere else kills the writer (measured).
        if !self.in_tag {
            return self.poison(WR_E_INVALIDACTION);
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        let Some(local) = local.filter(|s| !s.is_empty()) else {
            return E_INVALIDARG;
        };
        if !ncname(local) {
            return WC_E_NAMECHARACTER;
        }
        let prefix = prefix.filter(|s| !s.is_empty());
        if prefix.is_some_and(|p| !ncname(p)) {
            return WC_E_NAMECHARACTER;
        }
        let uri = uri.filter(|s| !s.is_empty());
        let value = value.unwrap_or("");

        // The reserved prefixes, which are not namespaces to resolve.
        if prefix == Some("xmlns") {
            let Some(name) = join("xmlns", local) else {
                return E_OUTOFMEMORY;
            };
            if let Some(hr) = self.duplicate(&name) {
                return hr;
            }
            let declared = uri.unwrap_or(value);
            // The prefix the open tag is in stands for the namespace
            // the tag declares for it, and declaring it for another
            // here is the one that is refused -- while the same
            // prefix declared again on an element inside is a
            // namespace of its own and is written (measured).
            if self.own_declares.as_ref().is_some_and(|(p, u)| p == local && u != declared) {
                record_head(
                    "IXmlWriter::WriteAttributeString(prefix declared here for another namespace)",
                    local,
                    LEDGER_OTHER,
                    0,
                );
                return WR_E_NSPREFIXDECLARED;
            }
            // The declaration the start tag is waiting to write for its
            // own name, written here instead: one declaration, where
            // the program put it (measured).
            if self.own_says(local, declared) {
                self.own = Vec::new();
                self.own_declares = None;
            }
            self.emit(b" ");
            self.emit(name.as_bytes());
            self.emit(b"=\"");
            self.emit_attr_value(declared);
            self.emit(b"\"");
            if !self.declared_here(local, declared) || !self.keep(name) {
                return E_OUTOFMEMORY;
            }
            return self.written();
        }
        if prefix.is_none() && local == "xmlns" {
            // A default namespace is WriteStartElement's to declare --
            // except where the program writes the very declaration the
            // open tag is waiting to write for itself, which is that
            // declaration and not a second one, and except for the
            // empty one where no default namespace is in scope, which
            // says what is already so (measured).
            let resets = value.is_empty() && self.uri_of("").unwrap_or("").is_empty();
            if !resets && !self.own_says("", value) {
                record_head(
                    "IXmlWriter::WriteAttributeString(a default namespace the element is not in)",
                    value,
                    LEDGER_OTHER,
                    0,
                );
                return WR_E_NSPREFIXDECLARED;
            }
            self.own = Vec::new();
            self.own_declares = None;
            let Some(name) = owned("xmlns") else {
                return E_OUTOFMEMORY;
            };
            if let Some(hr) = self.duplicate(&name) {
                return hr;
            }
            self.emit(b" xmlns=\"");
            self.emit_attr_value(value);
            self.emit(b"\"");
            if !self.keep(name) {
                return E_OUTOFMEMORY;
            }
            return self.written();
        }
        if prefix == Some("xml") && local == "space" && value != "default" && value != "preserve" {
            return WR_E_INVALIDXMLSPACE;
        }

        // The name as it will be written, and the declaration it needs,
        // which goes at the end of the start tag.
        let mut declare: Option<(String, &str)> = None;
        let name = match (prefix, uri) {
            // The xml prefix is declared everywhere.
            (Some("xml"), _) => join("xml", local),
            (Some(p), Some(u)) => {
                if self.uri_of(p) != Some(u) {
                    match owned(p) {
                        Some(p) => declare = Some((p, u)),
                        None => return E_OUTOFMEMORY,
                    }
                }
                join(p, local)
            }
            // A prefix nothing declares, with no namespace to declare
            // it with, is dropped (measured).
            (Some(p), None) => {
                if self.uri_of(p).is_some() {
                    join(p, local)
                } else {
                    owned(local)
                }
            }
            (None, Some(u)) => match self.prefix_of(u) {
                Some(p) => join(p, local),
                None => match self.invented_prefix() {
                    Some(p) => {
                        let name = join(&p, local);
                        declare = Some((p, u));
                        name
                    }
                    None => return E_OUTOFMEMORY,
                },
            },
            (None, None) => owned(local),
        };
        let Some(name) = name else {
            return E_OUTOFMEMORY;
        };
        if let Some(hr) = self.duplicate(&name) {
            return hr;
        }
        self.emit(b" ");
        self.emit(name.as_bytes());
        self.emit(b"=\"");
        self.emit_attr_value(value);
        self.emit(b"\"");
        if !self.keep(name) {
            return E_OUTOFMEMORY;
        }
        if let Some((p, u)) = declare {
            let bytes = core::mem::take(&mut self.pending);
            self.pending = self.declare_aside(bytes, &p, u);
            if !self.declared_here(&p, u) {
                return E_OUTOFMEMORY;
            }
        }
        self.written()
    }

    /// The code for an attribute this start tag already has.
    /// A namespace declaration read off a reader, written into the tag
    /// the copy has open. WriteNode writes the declarations a document
    /// carries whatever a program writing the same attribute itself
    /// would be answered -- a child that leaves its parent's default
    /// namespace (`xmlns=\"\"`) is copied and refused (measured) -- so a
    /// copy declares through this and not through WriteAttributeString.
    fn declaration_copied(&mut self, prefix: &str, uri: &str) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        let name = if prefix.is_empty() { owned("xmlns") } else { join("xmlns", prefix) };
        let Some(name) = name else {
            return E_OUTOFMEMORY;
        };
        if let Some(hr) = self.duplicate(&name) {
            return hr;
        }
        // The one the start tag is waiting to write for its own name is
        // this one: it is written here and not again at the tag's end.
        if self.own_says(prefix, uri) {
            self.own = Vec::new();
            self.own_declares = None;
        } else if !self.declared_here(prefix, uri) {
            return E_OUTOFMEMORY;
        }
        self.emit(b" ");
        self.emit(name.as_bytes());
        self.emit(b"=\"");
        self.emit_attr_value(uri);
        self.emit(b"\"");
        if !self.keep(name) {
            return E_OUTOFMEMORY;
        }
        self.written()
    }

    /// Whether the open start tag is waiting to declare this very
    /// namespace for this very prefix (the empty one for a default
    /// namespace).
    fn own_says(&self, prefix: &str, uri: &str) -> bool {
        self.own_declares.as_ref().is_some_and(|(p, u)| p == prefix && u == uri)
    }

    fn duplicate(&self, name: &str) -> Option<HResult> {
        self.attrs.iter().any(|a| a == name).then_some(WR_E_DUPLICATEATTRIBUTE)
    }

    /// Keeps an attribute's name, to answer the next one that repeats
    /// it.
    fn keep(&mut self, name: String) -> bool {
        if self.attrs.try_reserve(1).is_err() {
            return false;
        }
        self.attrs.push(name);
        true
    }

    fn end_element(&mut self, full: bool) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        // Nothing to end: the call is wrong, and the writer is not
        // (measured).
        if self.open.is_empty() {
            return E_INVALIDARG;
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        if full {
            self.finish_tag();
        }
        self.close_element();
        self.written()
    }

    fn end_document(&mut self) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        // Where WriteStartDocument answers for the place before the
        // output, this one answers for the output first (measured,
        // both).
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        // A fragment has no document to end (measured). Neither has a
        // writer that has written no element: this call ends what an
        // element opened, so a comment on its own is not a document to
        // end, and a document is ended once (measured, all three).
        if self.fragment() || !self.rooted || self.ended {
            return WR_E_INVALIDACTION;
        }
        self.ended = true;
        while !self.open.is_empty() {
            self.close_element();
        }
        self.written()
    }

    /// WriteString and WriteChars: character data.
    fn string(&mut self, value: Option<&str>) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        let place = self.text_place();
        if place != S_OK {
            return place;
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        // Nothing to write is not an error (measured).
        let Some(value) = value else {
            return S_OK;
        };
        self.open_content(true);
        self.emit_text(value);
        self.written()
    }

    /// WriteRaw and WriteRawChars: markup of the caller's own, which is
    /// written as it is.
    fn raw(&mut self, value: Option<&str>) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        let Some(value) = value else {
            return S_OK;
        };
        self.open_content(true);
        self.emit(value.as_bytes());
        self.written()
    }

    fn whitespace(&mut self, value: Option<&str>) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        let Some(value) = value else {
            return S_OK;
        };
        // White space is allowed at the top of a document where text is
        // not, and anything else here is refused without killing the
        // writer (measured).
        if !value.chars().all(|c| c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            return WR_E_NONWHITESPACE;
        }
        self.open_content(true);
        self.emit(value.as_bytes());
        self.written()
    }

    fn cdata(&mut self, value: Option<&str>) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        let place = self.text_place();
        if place != S_OK {
            return place;
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        self.open_content(true);
        self.emit(b"<![CDATA[");
        // A section cannot hold what ends it, so the text is cut in two
        // around it (measured).
        let mut left = value.unwrap_or("");
        while let Some(at) = left.find("]]>") {
            self.emit(&left.as_bytes()[..at]);
            self.emit(b"]]]]><![CDATA[>");
            left = &left[at + 3..];
        }
        self.emit(left.as_bytes());
        self.emit(b"]]>");
        self.written()
    }

    fn comment(&mut self, value: Option<&str>) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        self.open_content(false);
        let depth = self.open.len();
        self.indent_at(depth);
        self.emit(b"<!--");
        // A comment keeps what would end it apart instead of refusing
        // it: a hyphen after a hyphen, and one at the end, gets a space
        // before the next (measured).
        let mut last = '\0';
        for c in value.unwrap_or("").chars() {
            if c == '-' && last == '-' {
                self.emit(b" ");
            }
            self.emit_char(c);
            last = c;
        }
        if last == '-' {
            self.emit(b" ");
        }
        self.emit(b"-->");
        self.written()
    }

    fn pi(&mut self, name: Option<&str>, value: Option<&str>) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        let Some(name) = name.filter(|s| !s.is_empty()) else {
            return E_INVALIDARG;
        };
        if !prefixed_name(name) {
            return WC_E_NAMECHARACTER;
        }
        // The one reserved name, which kills the writer (measured; XML
        // reserves it however it is spelled).
        if name.eq_ignore_ascii_case("xml") {
            return self.poison(WR_E_INVALIDACTION);
        }
        self.open_content(false);
        let depth = self.open.len();
        self.indent_at(depth);
        self.emit(b"<?");
        self.emit(name.as_bytes());
        if let Some(value) = value.filter(|s| !s.is_empty()) {
            self.emit(b" ");
            self.emit(value.as_bytes());
        }
        self.emit(b"?>");
        self.written()
    }

    fn doc_type(
        &mut self,
        name: Option<&str>,
        public: Option<&str>,
        system: Option<&str>,
        subset: Option<&str>,
    ) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        // A doctype goes before the root element and there is one of
        // them; asking for another kills the writer (measured).
        if self.dtd || self.rooted || !self.open.is_empty() {
            return self.poison(WR_E_INVALIDACTION);
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        let Some(name) = name.filter(|s| !s.is_empty()) else {
            return E_INVALIDARG;
        };
        if !prefixed_name(name) {
            return WC_E_NAMECHARACTER;
        }
        let depth = self.open.len();
        self.indent_at(depth);
        self.emit(b"<!DOCTYPE ");
        self.emit(name.as_bytes());
        match (public.filter(|s| !s.is_empty()), system.filter(|s| !s.is_empty())) {
            (Some(public), system) => {
                if system.is_none() {
                    // A public identifier comes with a system one in
                    // every document this was measured against.
                    record_kind(b"IXmlWriter::WriteDocType(public, no system)", LEDGER_OTHER, 0);
                }
                self.emit(b" PUBLIC \"");
                self.emit(public.as_bytes());
                self.emit(b"\" \"");
                self.emit(system.unwrap_or("").as_bytes());
                self.emit(b"\"");
            }
            (None, Some(system)) => {
                self.emit(b" SYSTEM \"");
                self.emit(system.as_bytes());
                self.emit(b"\"");
            }
            (None, None) => {}
        }
        if let Some(subset) = subset.filter(|s| !s.is_empty()) {
            self.emit(b" [");
            self.emit(subset.as_bytes());
            self.emit(b"]");
        }
        self.emit(b">");
        self.dtd = true;
        self.written()
    }

    fn char_entity(&mut self, ch: u16) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        let place = self.text_place();
        if place != S_OK {
            return place;
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        if !xml_char(u32::from(ch)) {
            return WC_E_XMLCHARACTER;
        }
        self.open_content(true);
        self.emit_reference(u32::from(ch));
        self.written()
    }

    fn surrogate(&mut self, low: u16, high: u16) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        let place = self.text_place();
        if place != S_OK {
            return place;
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        if !(0xdc00..=0xdfff).contains(&low) || !(0xd800..=0xdbff).contains(&high) {
            return WC_E_XMLCHARACTER;
        }
        let code = 0x1_0000 + ((u32::from(high) - 0xd800) << 10) + (u32::from(low) - 0xdc00);
        self.open_content(true);
        self.emit_reference(code);
        self.written()
    }

    fn entity_ref(&mut self, name: Option<&str>) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        let place = self.text_place();
        if place != S_OK {
            return place;
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        let Some(name) = name.filter(|s| !s.is_empty()) else {
            return E_INVALIDARG;
        };
        // Whether anything declared it is the document's business, not
        // the writer's (measured: an unknown entity is written).
        if !prefixed_name(name) {
            return WC_E_NAMECHARACTER;
        }
        self.open_content(true);
        self.emit(b"&");
        self.emit(name.as_bytes());
        self.emit(b";");
        self.written()
    }

    /// WriteName and WriteNmToken: text that is a name, written as it
    /// is.
    fn name(&mut self, value: Option<&str>, token: bool) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        let place = self.text_place();
        if place != S_OK {
            return place;
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        let Some(value) = value.filter(|s| !s.is_empty()) else {
            return E_INVALIDARG;
        };
        let ok = if token { nmtoken(value) } else { prefixed_name(value) };
        if !ok {
            return WC_E_NAMECHARACTER;
        }
        self.open_content(true);
        self.emit(value.as_bytes());
        self.written()
    }

    fn qualified_name(&mut self, local: Option<&str>, uri: Option<&str>) -> HResult {
        if self.alive() != S_OK {
            return self.alive();
        }
        let place = self.text_place();
        if place != S_OK {
            return place;
        }
        if self.out.is_null() {
            return E_UNEXPECTED;
        }
        let Some(local) = local.filter(|s| !s.is_empty()) else {
            return E_INVALIDARG;
        };
        if !ncname(local) {
            return WC_E_NAMECHARACTER;
        }
        // A name in a namespace nothing declared cannot be written, and
        // the refusal does not kill the writer (measured).
        let prefix = match uri.filter(|s| !s.is_empty()) {
            None => None,
            Some(uri) => {
                if self.uri_of("") == Some(uri) {
                    None
                } else {
                    match self.prefix_of(uri) {
                        Some(p) => match owned(p) {
                            Some(p) => Some(p),
                            None => return E_OUTOFMEMORY,
                        },
                        None => return WR_E_NAMESPACEUNDECLARED,
                    }
                }
            }
        };
        self.open_content(true);
        if let Some(prefix) = prefix {
            self.emit(prefix.as_bytes());
            self.emit(b":");
        }
        self.emit(local.as_bytes());
        self.written()
    }

    /// WriteElementString: a start tag, a value if there is one, and an
    /// end tag -- an empty element where there is none (measured).
    fn element_string(
        &mut self,
        prefix: Option<&str>,
        local: Option<&str>,
        uri: Option<&str>,
        value: Option<&str>,
    ) -> HResult {
        let hr = self.start_element(prefix, local, uri);
        if hr != S_OK {
            return hr;
        }
        if value.is_some() {
            let hr = self.string(value);
            if hr != S_OK {
                return hr;
            }
        }
        self.end_element(false)
    }
}

/// `this` as the writer we handed out.
fn obj<'a>(this: Obj) -> &'a mut Writer {
    // SAFETY: a live writer of ours; a writer is used by one thread at a
    // time (XmlLite's own is not thread safe either).
    unsafe { &mut *(this as *mut Writer) }
}

/// CreateXmlWriter: a writer with no output, whose properties are the
/// defaults and whose writes are E_UNEXPECTED until one is set.
#[unsafe(no_mangle)]
pub extern "system" fn CreateXmlWriter(riid: *const Guid, out: *mut Obj, malloc: Obj) -> HResult {
    // A writer with nowhere to put it is E_INVALIDARG, where the reader
    // answers E_POINTER (measured, both of them).
    if out.is_null() || riid.is_null() {
        return E_INVALIDARG;
    }
    put(out, core::ptr::null_mut());
    // SAFETY: the caller's IID.
    let iid = unsafe { *riid };
    if iid != IID_IXML_WRITER && iid != IID_IUNKNOWN {
        record_kind(b"CreateXmlWriter(iid)", LEDGER_UNSUPPORTED, data1(&iid));
        return E_NOINTERFACE;
    }
    if !malloc.is_null() {
        // A caller's IMalloc: the writer allocates from gala's heap
        // instead, which the ledger says rather than leaving it to be
        // guessed at.
        record_kind(b"CreateXmlWriter(IMalloc)", LEDGER_UNSUPPORTED, 0);
    }
    match try_box(Writer::new()) {
        Some(p) => {
            put(out, p.cast());
            // Not a gap: a writer was made. Without this row a run says
            // nothing about a program that asked for one and then wrote
            // nothing, which is the shape a failure here takes.
            record_kind(b"CreateXmlWriter", LEDGER_REACHED, 0);
            S_OK
        }
        None => E_OUTOFMEMORY,
    }
}

extern "system" fn query_interface(this: Obj, riid: *const Guid, out: *mut Obj) -> HResult {
    if out.is_null() || riid.is_null() {
        return E_INVALIDARG;
    }
    put(out, core::ptr::null_mut());
    // SAFETY: the caller's IID.
    let iid = unsafe { *riid };
    if iid != IID_IXML_WRITER && iid != IID_IUNKNOWN {
        record_kind(b"IXmlWriter::QueryInterface(iid)", LEDGER_UNSUPPORTED, data1(&iid));
        return E_NOINTERFACE;
    }
    add_ref(this);
    put(out, this);
    S_OK
}

extern "system" fn add_ref(this: Obj) -> u32 {
    obj(this).refs.fetch_add(1, Ordering::Relaxed) + 1
}

/// Release gives up a reference, and the last one ends the document:
/// what is open is closed and the bytes are handed over, where Flush
/// closes nothing (measured). A writer that was killed keeps the
/// unfinished document it had.
extern "system" fn release(this: Obj) -> u32 {
    let left = obj(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        let w = obj(this);
        w.close_all();
        w.hand_over();
        w.drop_output();
        // What the MultiLanguage property holds goes back: the one
        // reference SetProperty took, and the one writing took.
        let held = w.props[PROP_MULTI_LANGUAGE] as Obj;
        release_of(held);
        if w.writing {
            release_of(held);
        }
        // SAFETY: the last reference; nothing uses the object after.
        unsafe { free_box(this as *mut Writer) };
    }
    left
}

/// SetOutput: the stream to write to and the encoding to write it in,
/// which starts the writer over -- and NULL gives the output up,
/// leaving the writes E_UNEXPECTED (measured). What was buffered and
/// not flushed is dropped with it.
extern "system" fn set_output(this: Obj, output: Obj) -> HResult {
    let w = obj(this);
    w.drop_output();
    w.reset();
    if output.is_null() {
        return S_OK;
    }
    // An `IXmlWriterOutput` says what the stream is and what encoding
    // to write it in; anything else is asked to be a stream itself and
    // is written UTF-8. That question comes first, before the stream is
    // asked anything (measured).
    let (stream, enc, says) = taken(output).unwrap_or((output, Encoding::Utf8, Says::new("UTF-8")));
    match stream_of(stream) {
        Ok((stream, committable)) => {
            w.out = stream;
            w.committable = committable;
            w.enc = enc;
            w.says = says;
            w.mark_due = !enc.mark().is_empty();
            if !enc.known() {
                // Every write answers this until another output brings
                // an encoding gala can write. Flush still answers
                // S_OK, and the properties never lock, because nothing
                // is ever written (measured).
                w.dead = MX_E_ENCODING;
            }
            S_OK
        }
        Err(hr) => hr,
    }
}

extern "system" fn get_property(this: Obj, property: u32, value: *mut isize) -> HResult {
    // Past the end of the enumeration the out value is left as it was
    // (measured).
    let Some(&v) = obj(this).props.get(property as usize) else {
        return E_NOTIMPL;
    };
    if value.is_null() {
        return E_INVALIDARG;
    }
    put(value, v);
    S_OK
}

extern "system" fn set_property(this: Obj, property: u32, value: isize) -> HResult {
    let w = obj(this);
    if property as usize >= PROPS {
        return E_NOTIMPL;
    }
    // It is writing that locks the properties, not the output.
    // Writing locks them, and so does starting the document even
    // where the declaration is left out and no byte comes of it
    // (measured).
    if w.begun || w.started {
        return E_ACCESSDENIED;
    }
    match property as usize {
        PROP_MULTI_LANGUAGE => {
            // The object is held with a reference of the writer's own,
            // taken before the old one goes back; the encoding still
            // comes from the output and from nowhere else.
            let given = value as Obj;
            add_ref_of(given);
            let old = core::mem::replace(&mut w.props[PROP_MULTI_LANGUAGE], value);
            release_of(old as Obj);
            if value != 0 {
                record_kind(
                    b"IXmlWriter::SetProperty(MultiLanguage)",
                    LEDGER_UNSUPPORTED,
                    value as u64,
                );
            }
            return S_OK;
        }
        // Outside the enumeration: refused, and the old level stays
        // (measured).
        PROP_CONFORMANCE_LEVEL if !(LEVEL_AUTO..=LEVEL_DOCUMENT).contains(&value) => {
            return E_INVALIDARG;
        }
        PROP_UNDOCUMENTED if value != 0 => {
            record_kind(b"IXmlWriter::SetProperty(5)", LEDGER_UNSUPPORTED, value as u64);
        }
        _ => {}
    }
    w.props[property as usize] = value;
    S_OK
}

// ---------------------------------------------------------------------
// The three slots that copy from a reader.
// ---------------------------------------------------------------------

/// The slots of `IXmlReader` a copy calls. The reader belongs to the
/// caller and may be any implementation of the interface -- a program's
/// own as much as gala's -- so every call goes through its vtable.
const RD_READ: usize = 6;
const RD_GET_NODE_TYPE: usize = 7;
const RD_MOVE_TO_FIRST_ATTRIBUTE: usize = 8;
const RD_MOVE_TO_NEXT_ATTRIBUTE: usize = 9;
const RD_MOVE_TO_ELEMENT: usize = 11;
const RD_GET_NAMESPACE_URI: usize = 13;
const RD_GET_LOCAL_NAME: usize = 14;
const RD_GET_PREFIX: usize = 15;
const RD_GET_VALUE: usize = 16;
const RD_IS_DEFAULT: usize = 19;
const RD_IS_EMPTY_ELEMENT: usize = 20;
const RD_IS_EOF: usize = 25;

/// The node types a reader answers with (XmlNodeType).
const NODE_NONE: u32 = 0;
const NODE_ELEMENT: u32 = 1;
const NODE_TEXT: u32 = 3;
const NODE_CDATA: u32 = 4;
const NODE_PI: u32 = 7;
const NODE_COMMENT: u32 = 8;
const NODE_WHITESPACE: u32 = 13;
const NODE_END_ELEMENT: u32 = 15;
const NODE_DECLARATION: u32 = 17;

/// The reader a copy reads from.
struct Src(Obj);

impl Src {
    /// A slot that answers a number through an out pointer; the HRESULT
    /// is not read, since a reader that has nothing to say (the node
    /// type of no node) still writes the answer and says S_FALSE.
    fn number(&self, slot: usize) -> u32 {
        let mut v = 0;
        // SAFETY: the caller's reader, and a slot of IXmlReader that
        // takes one out pointer.
        unsafe {
            let vtable = *(self.0 as *const *const usize);
            let f: extern "system" fn(Obj, *mut u32) -> HResult =
                core::mem::transmute(*vtable.add(slot));
            f(self.0, &mut v);
        }
        v
    }

    /// A slot that answers a flag and takes nothing.
    fn flag(&self, slot: usize) -> bool {
        // SAFETY: the caller's reader, and a slot of IXmlReader that
        // takes nothing and answers a BOOL.
        unsafe {
            let vtable = *(self.0 as *const *const usize);
            let f: extern "system" fn(Obj) -> i32 = core::mem::transmute(*vtable.add(slot));
            f(self.0) != 0
        }
    }

    /// A slot that moves the reader and takes nothing.
    fn step(&self, slot: usize) -> HResult {
        // SAFETY: the caller's reader, and a slot of IXmlReader that
        // takes nothing and answers an HRESULT.
        unsafe {
            let vtable = *(self.0 as *const *const usize);
            let f: extern "system" fn(Obj) -> HResult = core::mem::transmute(*vtable.add(slot));
            f(self.0)
        }
    }

    /// A slot that answers a string the reader keeps, with its length.
    /// The characters are copied out at once: the reader is free to
    /// forget them the moment it is asked for anything else.
    fn string(&self, slot: usize) -> Result<Option<String>, HResult> {
        let mut p: *const u16 = core::ptr::null();
        let mut n = 0;
        // SAFETY: the caller's reader, and a slot of IXmlReader that
        // answers a string and its length through out pointers.
        let hr = unsafe {
            let vtable = *(self.0 as *const *const usize);
            let f: extern "system" fn(Obj, *mut *const u16, *mut u32) -> HResult =
                core::mem::transmute(*vtable.add(slot));
            f(self.0, &mut p, &mut n)
        };
        if hr != S_OK {
            return Err(hr);
        }
        arg_n(p, n)
    }

    /// The same, where a name the reader does not have reads as none and
    /// not as an empty one (the prefix of an element in no namespace).
    fn name(&self, slot: usize) -> Result<Option<String>, HResult> {
        Ok(self.string(slot)?.filter(|s| !s.is_empty()))
    }

    fn node_type(&self) -> u32 {
        self.number(RD_GET_NODE_TYPE)
    }

    fn read(&self) -> HResult {
        let mut ty = 0;
        // SAFETY: the caller's reader, and Read takes one out pointer.
        unsafe {
            let vtable = *(self.0 as *const *const usize);
            let f: extern "system" fn(Obj, *mut u32) -> HResult =
                core::mem::transmute(*vtable.add(RD_READ));
            f(self.0, &mut ty)
        }
    }
}

/// What a read that did not give a node means for the copy that asked
/// for it: the end of the document is S_FALSE and not a failure.
fn after_read(hr: HResult) -> HResult {
    if hr == S_FALSE { S_FALSE } else { hr }
}

/// The standalone the declaration the reader is on carries, as
/// WriteStartDocument takes it. A declaration's version, encoding and
/// standalone are read as its attributes.
fn declaration_standalone(r: &Src) -> u32 {
    let mut answer = STANDALONE_OMIT;
    let mut hr = r.step(RD_MOVE_TO_FIRST_ATTRIBUTE);
    while hr == S_OK {
        if r.string(RD_GET_LOCAL_NAME).is_ok_and(|l| l.as_deref() == Some("standalone")) {
            if let Ok(Some(value)) = r.string(RD_GET_VALUE) {
                answer = match value.as_str() {
                    "yes" => STANDALONE_YES,
                    "no" => STANDALONE_NO,
                    _ => STANDALONE_OMIT,
                };
            }
            break;
        }
        hr = r.step(RD_MOVE_TO_NEXT_ATTRIBUTE);
    }
    r.step(RD_MOVE_TO_ELEMENT);
    answer
}

/// The attributes of the element the reader is on, written into the
/// start tag the writer has open. The reader is left on the element it
/// was on, whether every attribute was written or one was refused.
fn copy_attributes(w: &mut Writer, r: &Src, defaults: bool) -> HResult {
    // There are no attributes anywhere but on an element, and asking
    // for them elsewhere is answered and not written (measured).
    if r.node_type() != NODE_ELEMENT {
        return E_UNEXPECTED;
    }
    let mut hr = r.step(RD_MOVE_TO_FIRST_ATTRIBUTE);
    while hr == S_OK {
        if defaults || !r.flag(RD_IS_DEFAULT) {
            let written = (|| {
                let prefix = r.name(RD_GET_PREFIX)?;
                let local = r.name(RD_GET_LOCAL_NAME)?;
                let uri = r.name(RD_GET_NAMESPACE_URI)?;
                let value = r.string(RD_GET_VALUE)?;
                // A namespace declaration is read as an attribute whose
                // own namespace is the one declarations live in, and
                // what it declares is its value: it is written as the
                // declaration it is, which is not a call a program
                // could always make itself.
                if prefix.as_deref() == Some("xmlns") {
                    let what = local.as_deref().unwrap_or("");
                    return Ok(w.declaration_copied(what, value.as_deref().unwrap_or("")));
                }
                if prefix.is_none() && local.as_deref() == Some("xmlns") {
                    return Ok(w.declaration_copied("", value.as_deref().unwrap_or("")));
                }
                Ok(w.attribute(
                    prefix.as_deref(),
                    local.as_deref(),
                    uri.as_deref(),
                    value.as_deref(),
                ))
            })();
            let answer = match written {
                Ok(hr) => hr,
                Err(hr) => hr,
            };
            if answer != S_OK {
                r.step(RD_MOVE_TO_ELEMENT);
                return answer;
            }
        }
        hr = r.step(RD_MOVE_TO_NEXT_ATTRIBUTE);
    }
    r.step(RD_MOVE_TO_ELEMENT);
    S_OK
}

/// The node the reader is on, written as the writer writes one: the
/// copy is the writer's own serialization and not the bytes the reader
/// read. The reader is not moved.
fn copy_node(w: &mut Writer, r: &Src, defaults: bool) -> HResult {
    let ty = r.node_type();
    let text = |slot: usize| r.string(slot);
    match ty {
        // No node yet: there is nothing to write, and nothing refuses.
        NODE_NONE => S_OK,
        NODE_DECLARATION => w.start_document(declaration_standalone(r)),
        NODE_ELEMENT => {
            let opened = (|| {
                let prefix = r.name(RD_GET_PREFIX)?;
                let local = r.name(RD_GET_LOCAL_NAME)?;
                let uri = r.name(RD_GET_NAMESPACE_URI)?;
                Ok(w.start_element(prefix.as_deref(), local.as_deref(), uri.as_deref()))
            })();
            match opened {
                Ok(S_OK) => copy_attributes(w, r, defaults),
                Ok(hr) | Err(hr) => hr,
            }
        }
        NODE_END_ELEMENT => w.end_element(false),
        NODE_TEXT => match text(RD_GET_VALUE) {
            Ok(v) => w.string(v.as_deref()),
            Err(hr) => hr,
        },
        NODE_CDATA => match text(RD_GET_VALUE) {
            Ok(v) => w.cdata(v.as_deref()),
            Err(hr) => hr,
        },
        NODE_WHITESPACE => match text(RD_GET_VALUE) {
            Ok(v) => w.whitespace(v.as_deref()),
            Err(hr) => hr,
        },
        NODE_COMMENT => match text(RD_GET_VALUE) {
            Ok(v) => w.comment(v.as_deref()),
            Err(hr) => hr,
        },
        NODE_PI => {
            let written = (|| {
                let name = r.name(RD_GET_LOCAL_NAME)?;
                let value = r.string(RD_GET_VALUE)?;
                Ok(w.pi(name.as_deref(), value.as_deref()))
            })();
            match written {
                Ok(hr) | Err(hr) => hr,
            }
        }
        // A doctype carries a public and a system identifier and an
        // internal subset, which a reader hands over in pieces no
        // measurement covers: the ledger names the node type the copy
        // stopped at.
        other => {
            record_kind(b"IXmlWriter::WriteNode(node type)", LEDGER_UNSUPPORTED, other as u64);
            E_NOTIMPL
        }
    }
}

/// WriteNode: the node the reader is on and everything inside it, or
/// the whole document where the reader has read nothing yet. The reader
/// is left on the node after what was copied, and S_FALSE says it
/// reached the end of the document doing so.
fn copy_tree(w: &mut Writer, r: &Src, defaults: bool) -> HResult {
    // Whether the writer can write at all is answered before the reader
    // is asked for anything: a copy that has nowhere to go leaves the
    // reader where it found it (measured -- a shallow copy after one
    // writes nothing, which it could not do had the reader moved).
    if w.out.is_null() {
        return E_UNEXPECTED;
    }
    let mut copied = 0;
    // A reader that has read nothing has the whole document ahead of
    // it: the copy is every node to its end.
    let whole = r.node_type() == NODE_NONE;
    if whole {
        if r.flag(RD_IS_EOF) {
            return S_FALSE;
        }
        let hr = r.read();
        if hr != S_OK {
            return after_read(hr);
        }
    }
    // The elements the copy has opened and has still to see the end of.
    let mut open = 0u32;
    let answer = loop {
        let ty = r.node_type();
        let empty = ty == NODE_ELEMENT && r.flag(RD_IS_EMPTY_ELEMENT);
        let hr = copy_node(w, r, defaults);
        if hr != S_OK {
            break hr;
        }
        copied += 1;
        if empty {
            // Nothing is inside it, and the reader gives no end of it:
            // the writer closes the tag itself.
            let hr = w.end_element(false);
            if hr != S_OK {
                break hr;
            }
        } else if ty == NODE_ELEMENT {
            open += 1;
        } else if ty == NODE_END_ELEMENT {
            open = open.saturating_sub(1);
        }
        let hr = r.read();
        if hr != S_OK {
            break after_read(hr);
        }
        if !whole && open == 0 {
            break S_OK;
        }
    };
    if copied != 0 {
        record_kind(b"IXmlWriter::WriteNode(nodes copied)", LEDGER_REACHED, copied);
    }
    // A copy that stopped: the node it stopped on and the answer that
    // stopped it, since the method's own row says only the code.
    if answer != S_OK && answer != S_FALSE {
        record_kind(
            b"IXmlWriter::WriteNode(stopped on node type)",
            LEDGER_OTHER,
            u64::from(r.node_type()) << 32 | answer as u32 as u64,
        );
    }
    answer
}

extern "system" fn write_attributes(
    this: Obj,
    reader: Obj,
    write_default_attributes: i32,
) -> HResult {
    if reader.is_null() {
        return E_INVALIDARG;
    }
    copy_attributes(obj(this), &Src(reader), write_default_attributes != 0)
}

extern "system" fn write_node(this: Obj, reader: Obj, write_default_attributes: i32) -> HResult {
    if reader.is_null() {
        return E_INVALIDARG;
    }
    copy_tree(obj(this), &Src(reader), write_default_attributes != 0)
}

extern "system" fn write_node_shallow(
    this: Obj,
    reader: Obj,
    write_default_attributes: i32,
) -> HResult {
    if reader.is_null() {
        return E_INVALIDARG;
    }
    let r = Src(reader);
    // Past the end of the document there is no node to write.
    if r.flag(RD_IS_EOF) {
        return S_FALSE;
    }
    copy_node(obj(this), &r, write_default_attributes != 0)
}

/// The strings a method takes, as the arguments the writer works on.
macro_rules! strings {
    ($($name:ident),+) => {
        $(let $name = match arg($name) { Ok(s) => s, Err(hr) => return hr };)+
    };
}

extern "system" fn write_attribute_string(
    this: Obj,
    prefix: *const u16,
    local: *const u16,
    uri: *const u16,
    value: *const u16,
) -> HResult {
    strings!(prefix, local, uri, value);
    obj(this).attribute(prefix.as_deref(), local.as_deref(), uri.as_deref(), value.as_deref())
}

extern "system" fn write_cdata(this: Obj, value: *const u16) -> HResult {
    strings!(value);
    obj(this).cdata(value.as_deref())
}

extern "system" fn write_char_entity(this: Obj, ch: u16) -> HResult {
    obj(this).char_entity(ch)
}

extern "system" fn write_chars(this: Obj, chars: *const u16, count: u32) -> HResult {
    let value = match arg_n(chars, count) {
        Ok(s) => s,
        Err(hr) => return hr,
    };
    obj(this).string(value.as_deref())
}

extern "system" fn write_comment(this: Obj, value: *const u16) -> HResult {
    strings!(value);
    obj(this).comment(value.as_deref())
}

extern "system" fn write_doc_type(
    this: Obj,
    name: *const u16,
    public: *const u16,
    system: *const u16,
    subset: *const u16,
) -> HResult {
    strings!(name, public, system, subset);
    obj(this).doc_type(name.as_deref(), public.as_deref(), system.as_deref(), subset.as_deref())
}

extern "system" fn write_element_string(
    this: Obj,
    prefix: *const u16,
    local: *const u16,
    uri: *const u16,
    value: *const u16,
) -> HResult {
    strings!(prefix, local, uri, value);
    obj(this).element_string(prefix.as_deref(), local.as_deref(), uri.as_deref(), value.as_deref())
}

extern "system" fn write_end_document(this: Obj) -> HResult {
    obj(this).end_document()
}

extern "system" fn write_end_element(this: Obj) -> HResult {
    obj(this).end_element(false)
}

extern "system" fn write_entity_ref(this: Obj, name: *const u16) -> HResult {
    strings!(name);
    obj(this).entity_ref(name.as_deref())
}

extern "system" fn write_full_end_element(this: Obj) -> HResult {
    obj(this).end_element(true)
}

extern "system" fn write_name(this: Obj, value: *const u16) -> HResult {
    strings!(value);
    obj(this).name(value.as_deref(), false)
}

extern "system" fn write_nmtoken(this: Obj, value: *const u16) -> HResult {
    strings!(value);
    obj(this).name(value.as_deref(), true)
}

extern "system" fn write_pi(this: Obj, name: *const u16, value: *const u16) -> HResult {
    strings!(name, value);
    obj(this).pi(name.as_deref(), value.as_deref())
}

extern "system" fn write_qualified_name(this: Obj, local: *const u16, uri: *const u16) -> HResult {
    strings!(local, uri);
    obj(this).qualified_name(local.as_deref(), uri.as_deref())
}

extern "system" fn write_raw(this: Obj, value: *const u16) -> HResult {
    strings!(value);
    obj(this).raw(value.as_deref())
}

extern "system" fn write_raw_chars(this: Obj, chars: *const u16, count: u32) -> HResult {
    let value = match arg_n(chars, count) {
        Ok(s) => s,
        Err(hr) => return hr,
    };
    obj(this).raw(value.as_deref())
}

extern "system" fn write_start_document(this: Obj, standalone: u32) -> HResult {
    obj(this).start_document(standalone)
}

extern "system" fn write_start_element(
    this: Obj,
    prefix: *const u16,
    local: *const u16,
    uri: *const u16,
) -> HResult {
    strings!(prefix, local, uri);
    obj(this).start_element(prefix.as_deref(), local.as_deref(), uri.as_deref())
}

extern "system" fn write_string(this: Obj, value: *const u16) -> HResult {
    strings!(value);
    obj(this).string(value.as_deref())
}

extern "system" fn write_surrogate_char_entity(this: Obj, low: u16, high: u16) -> HResult {
    obj(this).surrogate(low, high)
}

extern "system" fn write_whitespace(this: Obj, value: *const u16) -> HResult {
    strings!(value);
    obj(this).whitespace(value.as_deref())
}

/// Flush hands over what is written, and closes nothing: a document
/// that is not finished is flushed as it stands, a dead writer
/// included (measured).
extern "system" fn flush(this: Obj) -> HResult {
    obj(this).hand_over()
}

// IXmlWriter's twenty-nine methods, as the ledger spells them and so
// as a `trace_from=` value names them. The slots are named in
// snake_case, as the reader's are, so each names its own method
// rather than deriving it from a prefix, and a slot no directive
// explains fails `cargo xtask gen-trace` -- which is how a method
// added to the vtable cannot be left untraced. QueryInterface,
// AddRef and Release are not wrapped: every program calls them on
// every object and they say nothing about what it is trying to do.
// gen-trace fn set_output IXmlWriter::SetOutput
// gen-trace fn get_property IXmlWriter::GetProperty
// gen-trace fn set_property IXmlWriter::SetProperty
// gen-trace fn write_attributes IXmlWriter::WriteAttributes
// gen-trace fn write_attribute_string IXmlWriter::WriteAttributeString
// gen-trace fn write_cdata IXmlWriter::WriteCData
// gen-trace fn write_char_entity IXmlWriter::WriteCharEntity
// gen-trace fn write_chars IXmlWriter::WriteChars
// gen-trace fn write_comment IXmlWriter::WriteComment
// gen-trace fn write_doc_type IXmlWriter::WriteDocType
// gen-trace fn write_element_string IXmlWriter::WriteElementString
// gen-trace fn write_end_document IXmlWriter::WriteEndDocument
// gen-trace fn write_end_element IXmlWriter::WriteEndElement
// gen-trace fn write_entity_ref IXmlWriter::WriteEntityRef
// gen-trace fn write_full_end_element IXmlWriter::WriteFullEndElement
// gen-trace fn write_name IXmlWriter::WriteName
// gen-trace fn write_nmtoken IXmlWriter::WriteNmToken
// gen-trace fn write_node IXmlWriter::WriteNode
// gen-trace fn write_node_shallow IXmlWriter::WriteNodeShallow
// gen-trace fn write_pi IXmlWriter::WriteProcessingInstruction
// gen-trace fn write_qualified_name IXmlWriter::WriteQualifiedName
// gen-trace fn write_raw IXmlWriter::WriteRaw
// gen-trace fn write_raw_chars IXmlWriter::WriteRawChars
// gen-trace fn write_start_document IXmlWriter::WriteStartDocument
// gen-trace fn write_start_element IXmlWriter::WriteStartElement
// gen-trace fn write_string IXmlWriter::WriteString
// gen-trace fn write_surrogate_char_entity IXmlWriter::WriteSurrogateCharEntity
// gen-trace fn write_whitespace IXmlWriter::WriteWhitespace
// gen-trace fn flush IXmlWriter::Flush
/// IXmlWriter's vtable, in xmllite.h's order (`user/xmllite_test` calls
/// every slot that takes no reader by its number).
static WRITER_VTABLE: VTable<32> = VTable([
    query_interface as *const (),
    add_ref as *const (),
    release as *const (),
    traced::set_output as *const (),
    traced::get_property as *const (),
    traced::set_property as *const (),
    traced::write_attributes as *const (),
    traced::write_attribute_string as *const (),
    traced::write_cdata as *const (),
    traced::write_char_entity as *const (),
    traced::write_chars as *const (),
    traced::write_comment as *const (),
    traced::write_doc_type as *const (),
    traced::write_element_string as *const (),
    traced::write_end_document as *const (),
    traced::write_end_element as *const (),
    traced::write_entity_ref as *const (),
    traced::write_full_end_element as *const (),
    traced::write_name as *const (),
    traced::write_nmtoken as *const (),
    traced::write_node as *const (),
    traced::write_node_shallow as *const (),
    traced::write_pi as *const (),
    traced::write_qualified_name as *const (),
    traced::write_raw as *const (),
    traced::write_raw_chars as *const (),
    traced::write_start_document as *const (),
    traced::write_start_element as *const (),
    traced::write_string as *const (),
    traced::write_surrogate_char_entity as *const (),
    traced::write_whitespace as *const (),
    traced::flush as *const (),
]);

// ==== generated by `cargo xtask gen-trace`: do not edit ====
/// The wrapper of every vtable slot of this module: each records
/// the first call that reaches its method, and every call at all
/// once `trace_from=` has armed one (`cargo xtask gen-trace`).
pub(crate) mod traced {
    use super::*;
    /// IXmlWriter::Flush, traced.
    pub(super) extern "system" fn flush(this: Obj) -> HResult {
        crate::traced!(b"IXmlWriter::Flush", [this]);
        let answer = super::flush(this);
        crate::answered_status!(b"IXmlWriter::Flush", answer);
        answer
    }
    /// IXmlWriter::GetProperty, traced.
    pub(super) extern "system" fn get_property(
        this: Obj,
        property: u32,
        value: *mut isize,
    ) -> HResult {
        crate::traced!(b"IXmlWriter::GetProperty", [this, property, value]);
        let answer = super::get_property(this, property, value);
        crate::answered_status!(b"IXmlWriter::GetProperty", answer);
        answer
    }
    /// IXmlWriter::SetOutput, traced.
    pub(super) extern "system" fn set_output(this: Obj, output: Obj) -> HResult {
        crate::traced!(b"IXmlWriter::SetOutput", [this, output]);
        let answer = super::set_output(this, output);
        crate::answered_status!(b"IXmlWriter::SetOutput", answer);
        answer
    }
    /// IXmlWriter::SetProperty, traced.
    pub(super) extern "system" fn set_property(this: Obj, property: u32, value: isize) -> HResult {
        crate::traced!(b"IXmlWriter::SetProperty", [this, property, value]);
        let answer = super::set_property(this, property, value);
        crate::answered_status!(b"IXmlWriter::SetProperty", answer);
        answer
    }
    /// IXmlWriter::WriteAttributeString, traced.
    pub(super) extern "system" fn write_attribute_string(
        this: Obj,
        prefix: *const u16,
        local: *const u16,
        uri: *const u16,
        value: *const u16,
    ) -> HResult {
        crate::traced!(b"IXmlWriter::WriteAttributeString", [this, prefix, local, uri, value]);
        let answer = super::write_attribute_string(this, prefix, local, uri, value);
        crate::answered_status!(b"IXmlWriter::WriteAttributeString", answer);
        answer
    }
    /// IXmlWriter::WriteAttributes, traced.
    pub(super) extern "system" fn write_attributes(
        _this: Obj,
        _reader: Obj,
        _write_default_attributes: i32,
    ) -> HResult {
        crate::traced!(b"IXmlWriter::WriteAttributes", [_this, _reader, _write_default_attributes]);
        let answer = super::write_attributes(_this, _reader, _write_default_attributes);
        crate::answered_status!(b"IXmlWriter::WriteAttributes", answer);
        answer
    }
    /// IXmlWriter::WriteCData, traced.
    pub(super) extern "system" fn write_cdata(this: Obj, value: *const u16) -> HResult {
        crate::traced!(b"IXmlWriter::WriteCData", [this, value]);
        let answer = super::write_cdata(this, value);
        crate::answered_status!(b"IXmlWriter::WriteCData", answer);
        answer
    }
    /// IXmlWriter::WriteCharEntity, traced.
    pub(super) extern "system" fn write_char_entity(this: Obj, ch: u16) -> HResult {
        crate::traced!(b"IXmlWriter::WriteCharEntity", [this, ch]);
        let answer = super::write_char_entity(this, ch);
        crate::answered_status!(b"IXmlWriter::WriteCharEntity", answer);
        answer
    }
    /// IXmlWriter::WriteChars, traced.
    pub(super) extern "system" fn write_chars(this: Obj, chars: *const u16, count: u32) -> HResult {
        crate::traced!(b"IXmlWriter::WriteChars", [this, chars, count]);
        let answer = super::write_chars(this, chars, count);
        crate::answered_status!(b"IXmlWriter::WriteChars", answer);
        answer
    }
    /// IXmlWriter::WriteComment, traced.
    pub(super) extern "system" fn write_comment(this: Obj, value: *const u16) -> HResult {
        crate::traced!(b"IXmlWriter::WriteComment", [this, value]);
        let answer = super::write_comment(this, value);
        crate::answered_status!(b"IXmlWriter::WriteComment", answer);
        answer
    }
    /// IXmlWriter::WriteDocType, traced.
    pub(super) extern "system" fn write_doc_type(
        this: Obj,
        name: *const u16,
        public: *const u16,
        system: *const u16,
        subset: *const u16,
    ) -> HResult {
        crate::traced!(b"IXmlWriter::WriteDocType", [this, name, public, system, subset]);
        let answer = super::write_doc_type(this, name, public, system, subset);
        crate::answered_status!(b"IXmlWriter::WriteDocType", answer);
        answer
    }
    /// IXmlWriter::WriteElementString, traced.
    pub(super) extern "system" fn write_element_string(
        this: Obj,
        prefix: *const u16,
        local: *const u16,
        uri: *const u16,
        value: *const u16,
    ) -> HResult {
        crate::traced!(b"IXmlWriter::WriteElementString", [this, prefix, local, uri, value]);
        let answer = super::write_element_string(this, prefix, local, uri, value);
        crate::answered_status!(b"IXmlWriter::WriteElementString", answer);
        answer
    }
    /// IXmlWriter::WriteEndDocument, traced.
    pub(super) extern "system" fn write_end_document(this: Obj) -> HResult {
        crate::traced!(b"IXmlWriter::WriteEndDocument", [this]);
        let answer = super::write_end_document(this);
        crate::answered_status!(b"IXmlWriter::WriteEndDocument", answer);
        answer
    }
    /// IXmlWriter::WriteEndElement, traced.
    pub(super) extern "system" fn write_end_element(this: Obj) -> HResult {
        crate::traced!(b"IXmlWriter::WriteEndElement", [this]);
        let answer = super::write_end_element(this);
        crate::answered_status!(b"IXmlWriter::WriteEndElement", answer);
        answer
    }
    /// IXmlWriter::WriteEntityRef, traced.
    pub(super) extern "system" fn write_entity_ref(this: Obj, name: *const u16) -> HResult {
        crate::traced!(b"IXmlWriter::WriteEntityRef", [this, name]);
        let answer = super::write_entity_ref(this, name);
        crate::answered_status!(b"IXmlWriter::WriteEntityRef", answer);
        answer
    }
    /// IXmlWriter::WriteFullEndElement, traced.
    pub(super) extern "system" fn write_full_end_element(this: Obj) -> HResult {
        crate::traced!(b"IXmlWriter::WriteFullEndElement", [this]);
        let answer = super::write_full_end_element(this);
        crate::answered_status!(b"IXmlWriter::WriteFullEndElement", answer);
        answer
    }
    /// IXmlWriter::WriteName, traced.
    pub(super) extern "system" fn write_name(this: Obj, value: *const u16) -> HResult {
        crate::traced!(b"IXmlWriter::WriteName", [this, value]);
        let answer = super::write_name(this, value);
        crate::answered_status!(b"IXmlWriter::WriteName", answer);
        answer
    }
    /// IXmlWriter::WriteNmToken, traced.
    pub(super) extern "system" fn write_nmtoken(this: Obj, value: *const u16) -> HResult {
        crate::traced!(b"IXmlWriter::WriteNmToken", [this, value]);
        let answer = super::write_nmtoken(this, value);
        crate::answered_status!(b"IXmlWriter::WriteNmToken", answer);
        answer
    }
    /// IXmlWriter::WriteNode, traced.
    pub(super) extern "system" fn write_node(
        _this: Obj,
        _reader: Obj,
        _write_default_attributes: i32,
    ) -> HResult {
        crate::traced!(b"IXmlWriter::WriteNode", [_this, _reader, _write_default_attributes]);
        let answer = super::write_node(_this, _reader, _write_default_attributes);
        crate::answered_status!(b"IXmlWriter::WriteNode", answer);
        answer
    }
    /// IXmlWriter::WriteNodeShallow, traced.
    pub(super) extern "system" fn write_node_shallow(
        _this: Obj,
        _reader: Obj,
        _write_default_attributes: i32,
    ) -> HResult {
        crate::traced!(
            b"IXmlWriter::WriteNodeShallow",
            [_this, _reader, _write_default_attributes]
        );
        let answer = super::write_node_shallow(_this, _reader, _write_default_attributes);
        crate::answered_status!(b"IXmlWriter::WriteNodeShallow", answer);
        answer
    }
    /// IXmlWriter::WriteProcessingInstruction, traced.
    pub(super) extern "system" fn write_pi(
        this: Obj,
        name: *const u16,
        value: *const u16,
    ) -> HResult {
        crate::traced!(b"IXmlWriter::WriteProcessingInstruction", [this, name, value]);
        let answer = super::write_pi(this, name, value);
        crate::answered_status!(b"IXmlWriter::WriteProcessingInstruction", answer);
        answer
    }
    /// IXmlWriter::WriteQualifiedName, traced.
    pub(super) extern "system" fn write_qualified_name(
        this: Obj,
        local: *const u16,
        uri: *const u16,
    ) -> HResult {
        crate::traced!(b"IXmlWriter::WriteQualifiedName", [this, local, uri]);
        let answer = super::write_qualified_name(this, local, uri);
        crate::answered_status!(b"IXmlWriter::WriteQualifiedName", answer);
        answer
    }
    /// IXmlWriter::WriteRaw, traced.
    pub(super) extern "system" fn write_raw(this: Obj, value: *const u16) -> HResult {
        crate::traced!(b"IXmlWriter::WriteRaw", [this, value]);
        let answer = super::write_raw(this, value);
        crate::answered_status!(b"IXmlWriter::WriteRaw", answer);
        answer
    }
    /// IXmlWriter::WriteRawChars, traced.
    pub(super) extern "system" fn write_raw_chars(
        this: Obj,
        chars: *const u16,
        count: u32,
    ) -> HResult {
        crate::traced!(b"IXmlWriter::WriteRawChars", [this, chars, count]);
        let answer = super::write_raw_chars(this, chars, count);
        crate::answered_status!(b"IXmlWriter::WriteRawChars", answer);
        answer
    }
    /// IXmlWriter::WriteStartDocument, traced.
    pub(super) extern "system" fn write_start_document(this: Obj, standalone: u32) -> HResult {
        crate::traced!(b"IXmlWriter::WriteStartDocument", [this, standalone]);
        let answer = super::write_start_document(this, standalone);
        crate::answered_status!(b"IXmlWriter::WriteStartDocument", answer);
        answer
    }
    /// IXmlWriter::WriteStartElement, traced.
    pub(super) extern "system" fn write_start_element(
        this: Obj,
        prefix: *const u16,
        local: *const u16,
        uri: *const u16,
    ) -> HResult {
        crate::traced!(b"IXmlWriter::WriteStartElement", [this, prefix, local, uri]);
        let answer = super::write_start_element(this, prefix, local, uri);
        crate::answered_status!(b"IXmlWriter::WriteStartElement", answer);
        answer
    }
    /// IXmlWriter::WriteString, traced.
    pub(super) extern "system" fn write_string(this: Obj, value: *const u16) -> HResult {
        crate::traced!(b"IXmlWriter::WriteString", [this, value]);
        let answer = super::write_string(this, value);
        crate::answered_status!(b"IXmlWriter::WriteString", answer);
        answer
    }
    /// IXmlWriter::WriteSurrogateCharEntity, traced.
    pub(super) extern "system" fn write_surrogate_char_entity(
        this: Obj,
        low: u16,
        high: u16,
    ) -> HResult {
        crate::traced!(b"IXmlWriter::WriteSurrogateCharEntity", [this, low, high]);
        let answer = super::write_surrogate_char_entity(this, low, high);
        crate::answered_status!(b"IXmlWriter::WriteSurrogateCharEntity", answer);
        answer
    }
    /// IXmlWriter::WriteWhitespace, traced.
    pub(super) extern "system" fn write_whitespace(this: Obj, value: *const u16) -> HResult {
        crate::traced!(b"IXmlWriter::WriteWhitespace", [this, value]);
        let answer = super::write_whitespace(this, value);
        crate::answered_status!(b"IXmlWriter::WriteWhitespace", answer);
        answer
    }
}
