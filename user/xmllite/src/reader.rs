//! `CreateXmlReader` and `IXmlReader`: the nodes of a document, one at
//! a time, over gala's XML scanner ([`gala_xml::Scan`]).
//!
//! What a reader hands its caller is the scan's events with a node type,
//! a depth and a position each. Everything here is measured on Windows
//! in `user/xmllite_test`, which reads the same document and the same
//! malformed ones against this:
//!
//! - an empty element is ONE node, with IsEmptyElement set, where the
//!   scan hands out a start and an end -- so that end is read and
//!   dropped;
//! - a start tag's depth is the element's, an end tag's is the depth of
//!   the content it closes (one more), and every other node's is the
//!   depth it sits at;
//! - the position is the column of the node's first character, counted
//!   from 1 and in characters, past the markup that opens it: the name
//!   of an element, an end tag, a processing instruction or the
//!   declaration, and the first character of a comment's or a CDATA
//!   section's content;
//! - a run of character data that is all white space is Whitespace
//!   wherever it stands, inside the root element as well as outside it;
//! - an element's namespace declarations are among its attributes, in
//!   the namespace `http://www.w3.org/2000/xmlns/`, and the XML
//!   declaration's `version` and `encoding` are attributes of it;
//! - a document that is not well formed fails the read that meets it
//!   with the code XmlLite answers for what the reader was looking for
//!   ([`error_code`]) and leaves the reader in the Error read state,
//!   which every later read answers again.
//!
//! The document is read whole from the input stream at SetInput and
//! decoded there (XmlLite reads it in chunks as its caller reads nodes;
//! gala's scanner works on the whole text), but bytes that do not
//! decode are answered by the FIRST READ and not by SetInput, which is
//! S_OK and leaves the reader Initial: XmlLite decodes as it reads, so
//! that is where its caller is told, and a program that looks only at
//! Read's code is told at all. What this reader asks of a
//! stream is what Windows' reader asks, measured: QueryInterface for
//! IStream and ISequentialStream::Read until it is given nothing -- no
//! AddRef, no Release, no Seek -- so a program may hand it a stream that
//! can do no more.
//!
//! Every string a getter hands out is kept for as long as the input
//! is, in a store the reader appends to and never reuses: a program
//! decides for itself when it reads what a getter's pointer points at,
//! and Word's package reader takes a part's `PartName`, moves on to the
//! next attribute for its `ContentType` and only then hands the name it
//! kept to Office's name service, which refuses a name holding a
//! character above 0x7f. A reader that freed a string when it moved on
//! would not answer wrongly -- it would answer with freed memory, whose
//! characters are whatever the allocator left behind, and the program
//! would report the package corrupt. XmlLite keeps them the same way
//! (measured in `xmllite_test`'s `lifetime` module: a value read from
//! the first attribute of the first element still reads after
//! MoveToNextAttribute, after MoveToElement and after every further
//! read to the end of the document, and two occurrences of one name
//! answer with pointers of their own), so the cost is the same as
//! Windows': a document read whole holds the strings of every node in
//! it until the input is set anew.
//!
//! Every property of XmlReaderProperty is kept, with the default
//! Windows gives it, and read back as it was set; the two that hold an
//! object (MultiLanguage, XmlResolver) are held with a reference of the
//! reader's own, and GetProperty hands the pointer back with another.
//! What a kept value does is measured too: ConformanceLevel Auto reads
//! as Fragment does, MaxElementDepth refuses the read that would go
//! deeper and 0 is no limit, and MaxEntityExpansion is kept and acted
//! on by neither reader (Windows' own does not enforce it). The
//! properties lock at the first read -- in the Interactive state every
//! SetProperty is E_ACCESSDENIED, and in the Initial, Error and
//! End-of-file states they are free again -- ReadState is never a
//! program's to set, and everything past the enumeration is E_NOTIMPL
//! both ways.
//!
//! Every attribute has a line and a position of its own, which is not
//! the element's: a start tag may be written over as many lines as it
//! has attributes, and the position is the column its name starts at
//! ([`gala_xml::Attr`]'s `line` and `pos`; the XML declaration's
//! pseudo-attributes are placed from where the scan says its data
//! starts).
//!
//! Limits, each recorded in the ledger when a program meets it: a DTD
//! is not parsed, so DtdProcessing stays Prohibit (XmlLite's own
//! default) and a program that asks for Parse is told -- a parsed DTD
//! is a DocumentType node, entity expansion and the attributes an
//! ATTLIST gives their values, measured on Windows and none of it in
//! gala's scanner (ROADMAP OF).
//! The MultiLanguage object is kept and never asked for an
//! encoding: where gala's decoder does not know the one an XML
//! declaration names, Windows calls
//! IMultiLanguage2::GetCharsetInfo on that object and answers
//! MX_E_ENCODING when the call fails.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use gala_xml::{Attr, Event, Reason, Scan};

use crate::{
    E_ACCESSDENIED, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, Guid,
    HResult, IID_ISEQUENTIAL_STREAM, IID_ISTREAM, IID_IUNKNOWN, LEDGER_NOT_IMPLEMENTED,
    LEDGER_OTHER, LEDGER_REACHED, LEDGER_UNSUPPORTED, Obj, S_FALSE, S_OK, VTable, add_ref_of,
    data1, free_box, guid, push, put, record_head, record_kind, release_of, text, try_box,
};

/// `IXmlReader` (xmllite.idl).
const IID_IXML_READER: Guid =
    guid(0x7279_fc81, 0x709d, 0x4095, [0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30]);

// XmlNodeType.
const NODE_NONE: u32 = 0;
const NODE_ELEMENT: u32 = 1;
const NODE_ATTRIBUTE: u32 = 2;
const NODE_TEXT: u32 = 3;
const NODE_CDATA: u32 = 4;
const NODE_PI: u32 = 7;
const NODE_COMMENT: u32 = 8;
const NODE_WHITESPACE: u32 = 13;
const NODE_END_ELEMENT: u32 = 15;
const NODE_XML_DECLARATION: u32 = 17;

// XmlReadState.
const STATE_INITIAL: isize = 0;
const STATE_INTERACTIVE: isize = 1;
const STATE_ERROR: isize = 2;
const STATE_END_OF_FILE: isize = 3;
/// A reader that never had an input. SetInput(NULL) does not leave one
/// here: it leaves the reader Initial, as a stream does, with nothing
/// to read (measured).
const STATE_CLOSED: isize = 4;

// XmlReaderProperty, the whole enumeration: a reader keeps every one of
// them, and nothing past them.
const PROP_MULTI_LANGUAGE: u32 = 0;
const PROP_CONFORMANCE_LEVEL: u32 = 1;
const PROP_RANDOM_ACCESS: u32 = 2;
const PROP_XML_RESOLVER: u32 = 3;
const PROP_DTD_PROCESSING: u32 = 4;
const PROP_READ_STATE: u32 = 5;
const PROP_MAX_ELEMENT_DEPTH: u32 = 6;
const PROP_MAX_ENTITY_EXPANSION: u32 = 7;

// XmlConformanceLevel, XmlReaderDtdProcessing.
const LEVEL_AUTO: isize = 0;
const LEVEL_FRAGMENT: isize = 1;
const LEVEL_DOCUMENT: isize = 2;
const DTD_PROHIBIT: isize = 0;
/// XmlReaderDtdProcessing_Parse: the whole document type declaration,
/// which gala's scanner does not read. Refused and recorded.
const DTD_PARSE: isize = 1;

/// What MaxElementDepth and MaxEntityExpansion are on a reader nobody
/// has set them on (measured).
const DEPTH_DEFAULT: isize = 256;
const ENTITY_DEFAULT: isize = 100_000;

// The codes XmlLite answers a read with, named as the SDK's XmlError
// enum names them. `user/xmllite_test` measures each on the document
// that provokes it; the two that are not measured say so in
// `error_code`.
const MX_E_INPUTEND: HResult = 0xc00c_ee01u32 as HResult;
const MX_E_ENCODINGSIGNATURE: HResult = 0xc00c_ee04u32 as HResult;
const WC_E_WHITESPACE: HResult = 0xc00c_ee21u32 as HResult;
const WC_E_SEMICOLON: HResult = 0xc00c_ee22u32 as HResult;
const WC_E_QUOTE: HResult = 0xc00c_ee24u32 as HResult;
const WC_E_EQUAL: HResult = 0xc00c_ee25u32 as HResult;
const WC_E_LESSTHAN: HResult = 0xc00c_ee26u32 as HResult;
const WC_E_XMLCHARACTER: HResult = 0xc00c_ee2bu32 as HResult;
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
const SC_E_MAXELEMENTDEPTH: HResult = 0xc00c_ee81u32 as HResult;

/// What the reader was looking for where it stopped, as the code
/// XmlLite answers that read with.
///
/// Every row but one is measured on Windows in `user/xmllite_test`,
/// which refuses the same documents: the three are one table in three
/// places (the reasons are pinned in `gala_xml`'s own tests), so a row
/// added to one belongs in the others. The one that is not measured is
/// gala's own: nesting past the scanner's limit, which XmlLite answers
/// for its own MaxElementDepth. Bytes that are not the encoding they
/// are taken for is a character XML does not allow to XmlLite, not an
/// encoding it cannot read (measured on a document that declares no
/// encoding and holds a byte that is not UTF-8). MX_E_ENCODINGSIGNATURE
/// is what bytes that do not pair up in UTF-16 are, with a mark or
/// without (measured; `encodings`). MX_E_ENCODING, for an encoding
/// gala's decoder has not got, is the gap it still leaves -- as is a
/// declaration whose encoding is not the one the bytes are in, which
/// Windows refuses and gala reads through (`encodings` records both
/// answers).
fn error_code(reason: Reason) -> HResult {
    match reason {
        Reason::Syntax | Reason::NoRoot => WC_E_SYNTAX,
        Reason::InputEnd => MX_E_INPUTEND,
        Reason::Whitespace => WC_E_WHITESPACE,
        Reason::Semicolon => WC_E_SEMICOLON,
        Reason::Equal => WC_E_EQUAL,
        Reason::Quote => WC_E_QUOTE,
        Reason::LessThan => WC_E_LESSTHAN,
        // A name, or an end tag where no element is open: both are a
        // character that cannot be part of a qualified name there.
        Reason::Name | Reason::NoStartTag => NC_E_QNAMECHARACTER,
        Reason::Comment => WC_E_COMMENT,
        Reason::CdSect => WC_E_CDSECT,
        Reason::Pi => WC_E_PI,
        Reason::RootElement => WC_E_ROOTELEMENT,
        Reason::ElementMatch => WC_E_ELEMENTMATCH,
        Reason::UniqueAttribute => WC_E_UNIQUEATTRIBUTE,
        Reason::XmlDecl => WC_E_TEXTXMLDECL,
        Reason::UndeclaredEntity => WC_E_UNDECLAREDENTITY,
        Reason::Dtd => WC_E_DTDPROHIBITED,
        Reason::UndeclaredPrefix => NC_E_UNDECLAREDPREFIX,
        Reason::EmptyUri => NC_E_EMPTYURI,
        Reason::MaxDepth => SC_E_MAXELEMENTDEPTH,
        Reason::Encoding => WC_E_XMLCHARACTER,
        Reason::EncodingSignature => MX_E_ENCODINGSIGNATURE,
    }
}

/// An empty string for a getter whose node has none: a caller reads to
/// the NUL, and never gets NULL.
static EMPTY: [u16; 1] = [0];

/// An ASCII string as the NUL-terminated UTF-16 a getter hands out.
const fn utf16<const N: usize>(s: &[u8]) -> [u16; N] {
    let mut units = [0u16; N];
    let mut i = 0;
    while i < s.len() {
        units[i] = s[i] as u16;
        i += 1;
    }
    units
}

/// The namespace a namespace declaration is in, and the local name of a
/// default one. XmlLite answers for both out of its own image -- the
/// same pointer in every document and in every reader (measured) -- and
/// not out of the document, which has the same text in it. A program
/// that interns the strings it is given can then key on the pointer, and
/// Word's package reader does exactly that: it holds what one part gave
/// it and looks the pointer up again while it reads the next (ROADMAP
/// OF, `user/xmllite_test` `interning`).
static XMLNS_NS_UNITS: [u16; 30] = utf16(b"http://www.w3.org/2000/xmlns/");
static XMLNS_UNITS: [u16; 6] = utf16(b"xmlns");

/// A string a getter hands out: NUL-terminated UTF-16, from the node
/// itself, from the reader's pool of names (one buffer per distinct
/// name, so the same name is the same pointer every time) or from this
/// image.
enum Wide {
    Own(Vec<u16>),
    Static(&'static [u16]),
    /// Where in [`Reader::pool`], which only [`Reader::parts`] can read.
    Pool(usize),
}

impl Default for Wide {
    fn default() -> Self {
        Wide::Own(Vec::new())
    }
}

impl Wide {
    /// `s` as the string a getter hands out, the node's own. False when
    /// out of memory, which leaves the string it held.
    fn set(&mut self, s: &str) -> bool {
        let mut units = Vec::new();
        // At most one unit per byte of UTF-8, plus the NUL.
        if units.try_reserve(s.len() + 1).is_err() {
            return false;
        }
        units.extend(s.encode_utf16());
        units.push(0);
        *self = Wide::Own(units);
        true
    }

    /// The units of a string that is not in the pool, NUL included.
    fn units(&self) -> Option<&[u16]> {
        match self {
            Wide::Own(units) => Some(if units.is_empty() { &EMPTY } else { units }),
            Wide::Static(units) => Some(units),
            Wide::Pool(_) => None,
        }
    }

    /// Whether this is `s`, so the pool answers with the buffer it
    /// already has rather than another of the same text.
    fn is(&self, s: &str) -> bool {
        match self.units() {
            Some(units) => {
                units.len() == s.encode_utf16().count() + 1
                    && units.iter().copied().take(units.len() - 1).eq(s.encode_utf16())
            }
            None => false,
        }
    }
}

/// The five strings a node's getters hand out, all valid at once (a
/// caller may hold every one of them before it reads the next node).
#[derive(Default)]
struct Names {
    qname: Wide,
    prefix: Wide,
    local: Wide,
    ns: Wide,
    value: Wide,
}

impl Names {
    /// The five strings of an attribute: its name is its own, and not
    /// the pool's, because XmlLite answers for two attributes of one
    /// name with a pointer each (measured, `interning`) -- it is
    /// elements whose names are one pointer per name. The prefix is the
    /// qualified name's own, so a caller gets the five from four. False
    /// when out of memory.
    fn set_own(&mut self, qname: &str, local: &str, value: &str) -> bool {
        self.qname.set(qname)
            && self.prefix.set(prefix_of(qname))
            && self.local.set(local)
            && self.value.set(value)
    }
}

/// How much of the document a refused read quotes.
const REFUSED_SHOWN: usize = 48;

/// The byte the line and character a refusal names start at, both
/// counted from 1, or the end of the text.
fn offset_of(text: &str, line: u32, column: u32) -> usize {
    let mut at = 0;
    for _ in 1..line {
        match text[at..].find('\n') {
            Some(n) => at += n + 1,
            None => return text.len(),
        }
    }
    for _ in 1..column {
        match text[at..].chars().next() {
            Some(c) => at += c.len_utf8(),
            None => return text.len(),
        }
    }
    at
}

/// A decimal number on the end of a row's name. This DLL builds its
/// names by hand and has no formatting machinery of its own.
fn push_decimal(s: &mut String, mut n: usize) {
    let mut digits = [b'0'; 20];
    let mut first = digits.len();
    loop {
        first -= 1;
        digits[first] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 || first == 0 {
            break;
        }
    }
    for d in &digits[first..] {
        s.push(char::from(*d));
    }
}

/// A refused read's message with how long the document was and what it
/// says where the read was refused.
///
/// The length comes first because a row is cut to fit [`ROOM`] and what
/// survives the cut should be what names the document: two package
/// parts of the same shape open with the same declaration, so the
/// opening does not tell them apart, and the length does. It is also
/// directly comparable with the count a writer records handing its
/// bytes over, which is what turns a round trip that gained two bytes
/// from a document nothing can identify into a pair of numbers that
/// disagree (ROADMAP OF).
///
/// Then up to [`REFUSED_SHOWN`] characters from the place of the
/// refusal, line ends written out, so the row names the markup and not
/// only the rule. A program that writes a document with this library
/// and reads it straight back -- which Word does, three times, in its
/// startup -- is refused by text of its own making, and nothing else in
/// a run holds that text.
fn refusal(text: &str, bytes: usize, msg: &str, line: u32, column: u32) -> String {
    let mut s = String::new();
    if s.try_reserve(msg.len() + REFUSED_SHOWN * 2 + 32).is_err() {
        return String::new();
    }
    s.push_str(msg);
    s.push_str(" in ");
    push_decimal(&mut s, bytes);
    s.push_str(" bytes at \"");
    for c in text[offset_of(text, line, column)..].chars().take(REFUSED_SHOWN) {
        match c {
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            '"' => s.push_str("\\\""),
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

/// The five strings of a node that has none of its own, which is where
/// index 0 of the store points: a getter answers with an empty string
/// and never with a dangling pointer, whatever a program asks of a node
/// before it has read one.
static EMPTY_NAMES: Names = Names {
    qname: Wide::Static(&EMPTY),
    prefix: Wide::Static(&EMPTY),
    local: Wide::Static(&EMPTY),
    ns: Wide::Static(&EMPTY),
    value: Wide::Static(&EMPTY),
};

/// The prefix of a qualified name, or "" when it has none.
fn prefix_of(qname: &str) -> &str {
    match qname.split_once(':') {
        Some((p, _)) => p,
        None => "",
    }
}

/// The node the reader is on.
struct Node {
    ty: u32,
    depth: u32,
    line: u32,
    pos: u32,
    empty: bool,
    /// Where the node's own five strings are, in [`Reader::kept`]:
    /// index 0 is the empty one, which a node that has none points at.
    names: usize,
    /// An element's attributes, or the XML declaration's
    /// pseudo-attributes, in the order they are written.
    attrs: Vec<Attr>,
}

impl Default for Node {
    fn default() -> Self {
        Node { ty: NODE_NONE, depth: 0, line: 0, pos: 0, empty: false, names: 0, attrs: Vec::new() }
    }
}

/// The reader object: its vtable, its references and where it has got
/// to in the document.
#[repr(C)]
struct Reader {
    vtable: *const (),
    refs: AtomicU32,
    /// The document, read whole from the input stream and decoded.
    text: String,
    scan: Scan,
    /// XmlReadState.
    state: isize,
    /// The code the read that failed answered, which every later read
    /// answers again until the input is set anew.
    failed: HResult,
    node: Node,
    /// The attribute the reader has moved to, an index into
    /// `node.attrs`.
    attr: Option<usize>,
    /// Where that attribute's five strings are, in [`Reader::kept`].
    attr_names: usize,
    /// Every string a getter has handed out since the input was set,
    /// which is what makes the pointer a getter answered with good for
    /// as long as the input is: a program may read a part name it took
    /// from one attribute after it has moved on to the next, and Word's
    /// package reader does exactly that. XmlLite keeps them the same
    /// way (measured: a value read from the first attribute of the
    /// first element still reads at the end of the document, and two
    /// occurrences of one name answer with pointers of their own, so
    /// the store is appended to and never reused), and so the cost is
    /// the same: a document read whole holds the strings of every node
    /// in it until the input is set anew.
    kept: Vec<Names>,
    /// How far into the value of the node (or the attribute) the reader
    /// is on ReadValueChunk has got, in UTF-16 units. Every Read and
    /// every move to an attribute or back starts it over.
    value_at: usize,
    /// One buffer per distinct name the reader has handed out, so the
    /// same name is the same pointer every time it is asked for -- which
    /// is what XmlLite does, and what a program that interns the strings
    /// it is given keys on (measured, `interning`; the pointers stay
    /// good because nothing in here is freed before the reader is).
    pool: Vec<Wide>,
    /// GetValue has handed this value out whole, so ReadValueChunk has
    /// nothing left to give (measured: the two are alternative ways of
    /// reading one value). Cleared with `value_at`.
    value_whole: bool,
    /// The elements the scan is inside, outermost first, as (namespace,
    /// qualified name, local name): an end tag's event carries no names
    /// and a reader answers for them.
    open: Vec<(String, String, String)>,
    /// The scan's end of an empty element, still to be read and dropped.
    drop_end: bool,
    /// XmlReaderProperty, each as a program set it (ConformanceLevel,
    /// RandomAccess, DtdProcessing, MaxElementDepth,
    /// MaxEntityExpansion): the value set is the value read back, so
    /// Auto stays Auto and a depth limit nothing enforces is still
    /// answered for.
    level: isize,
    random_access: isize,
    dtd: isize,
    max_depth: isize,
    max_entity: isize,
    /// The MultiLanguage and XmlResolver objects, each held with a
    /// reference of the reader's own from the SetProperty that gave it
    /// until the reader is released or another takes its place.
    multi_language: Obj,
    resolver: Obj,
    /// Whether the reader has an input at all: SetInput(NULL) leaves it
    /// Initial, like a stream, with nothing to read.
    has_input: bool,
    /// The input stream, held from SetInput until a read takes the
    /// document out of it. XmlLite reads nothing at SetInput -- it asks
    /// the input for IXmlReaderInput, then for IStream, and stops there
    /// -- and from the first read on asks the stream for 4000 bytes at
    /// a time as the caller walks the document (measured). A program
    /// that sets an input and never reads therefore gets its stream
    /// back where it left it, which is what Word's package layer counts
    /// on: it hands a part over, asks the reader for the node it stands
    /// on, never reads, and then reads the part itself (ROADMAP OF).
    stream: Obj,
    /// The document has been taken out of [`Reader::stream`], so no
    /// read asks it for more. The stream itself is held until the input
    /// is replaced or given up, which is when XmlLite lets it go: it
    /// keeps its reference for as long as the stream is the input, and
    /// not merely until it has read it (measured).
    stream_read: bool,
    /// The document's first element has been named in the ledger. A run
    /// leaves the byte count of every document a program hands over, and
    /// a count alone does not say which document it was: the root
    /// element's name and namespace do, and they are what a transcript
    /// is compared against (the parts of a Word package are one named
    /// case each in `user/xmllite_test`). One row a document, deduped by
    /// the ledger, so documents of a kind collapse into one.
    named: bool,
    /// A document that did not decode, which the first read answers
    /// (SetInput took the input and said S_OK).
    pending: Option<gala_xml::Error>,
    /// How many bytes the input stream held, as the program handed them
    /// over and before they were decoded. A refusal names it, because
    /// it is the one measure of the document that can be compared with
    /// what wrote it: the count a writer records handing over
    /// (`IXmlWriter hands its bytes over`) is in the same bytes, so a
    /// round trip that loses or gains any shows up as the two numbers
    /// differing and needs nothing else kept (ROADMAP OF).
    input_bytes: usize,
}

impl Reader {
    fn new() -> Self {
        Reader {
            vtable: &READER_VTABLE as *const VTable<26> as *const (),
            refs: AtomicU32::new(1),
            text: String::new(),
            scan: Scan::new(),
            state: STATE_CLOSED,
            failed: S_OK,
            node: Node::default(),
            attr: None,
            attr_names: 0,
            kept: Vec::new(),
            value_at: 0,
            pool: Vec::new(),
            value_whole: false,
            open: Vec::new(),
            drop_end: false,
            level: LEVEL_DOCUMENT,
            random_access: 0,
            dtd: DTD_PROHIBIT,
            max_depth: DEPTH_DEFAULT,
            max_entity: ENTITY_DEFAULT,
            multi_language: core::ptr::null_mut(),
            resolver: core::ptr::null_mut(),
            has_input: false,
            stream: core::ptr::null_mut(),
            stream_read: false,
            named: false,
            pending: None,
            input_bytes: 0,
        }
    }

    /// ConformanceLevel: a document has one root element, a fragment any
    /// number -- and Auto reads as a fragment does (measured).
    fn fragment(&self) -> bool {
        self.level != LEVEL_DOCUMENT
    }

    /// The input did not decode, which is what the first read answers:
    /// where the bytes stopped being the encoding they were taken for,
    /// and the Error state every read after it answers again.
    fn refuse_input(&mut self) -> HResult {
        let Some(e) = self.pending.take() else {
            return S_FALSE;
        };
        let hr = error_code(e.reason);
        let says = refusal(&self.text, self.input_bytes, &e.msg, e.line, e.column);
        record_head("IXmlReader::Read", &says, LEDGER_OTHER, u64::from(e.line));
        self.node = Node { line: e.line, pos: e.column, ..Node::default() };
        self.attr = None;
        self.state = STATE_ERROR;
        self.failed = hr;
        hr
    }

    /// Back to a reader with no input, which SetInput does before it
    /// takes one: everything a document left behind is dropped.
    fn reset(&mut self) {
        self.text = String::new();
        self.scan = Scan::new();
        self.state = STATE_CLOSED;
        self.failed = S_OK;
        self.node = Node::default();
        self.attr = None;
        self.attr_names = 0;
        // What the caller was handed stays where it is: a string the
        // reader gave out is still readable after the input is replaced,
        // and goes only when the next document is read -- measured on
        // Windows' reader, whose buffer is written over in place at that
        // read (the pointer itself never moves). A program that keeps a
        // part name it took from one document while it opens the next
        // reads its own text there, and MSO keeps such strings.
        self.open = Vec::new();
        self.drop_end = false;
        self.has_input = false;
        // The input is given up here, which is where its stream's
        // reference goes back -- read or not, and a stream that was
        // never read goes back untouched.
        let stream = core::mem::replace(&mut self.stream, core::ptr::null_mut());
        release_of(stream);
        self.stream_read = false;
        self.named = false;
        self.pending = None;
        self.input_bytes = 0;
    }

    /// The next node of the document, or the error the scan refuses it
    /// with.
    fn step(&mut self) -> HResult {
        loop {
            // Read before the event, this is where the node the event
            // describes starts: every character of the document belongs
            // to one node.
            let (line, pos) = self.scan.line_position(&self.text);
            let event = match self.scan.next_event(&self.text) {
                Ok(event) => event,
                Err(e) => {
                    let hr = error_code(e.reason);
                    // What the document was refused for: a program that
                    // stops on a document gala's reader will not read
                    // leaves this line behind.
                    let says = refusal(&self.text, self.input_bytes, &e.msg, e.line, e.column);
                    record_head("IXmlReader::Read", &says, LEDGER_OTHER, u64::from(e.line));
                    // Where the document was refused, as `gala_xml`
                    // counts it, so a caller that asks after a failed
                    // read is told the place and not nothing.
                    self.node = Node { line: e.line, pos: e.column, ..Node::default() };
                    self.attr = None;
                    self.restart_value();
                    self.state = STATE_ERROR;
                    self.failed = hr;
                    return hr;
                }
            };
            if self.drop_end && matches!(event, Event::EndElement) {
                // The second half of an empty element: one node to a
                // reader, which has had its start tag already.
                self.drop_end = false;
                self.open.pop();
                continue;
            }
            return self.on(event, line, pos);
        }
    }

    /// The node an event describes, as the reader answers for it.
    fn on(&mut self, event: Event, line: u32, pos: u32) -> HResult {
        self.attr = None;
        // A new node's value has not been read in chunks yet.
        self.restart_value();
        self.node = Node { line, ..Node::default() };
        let depth = self.scan.depth() as u32;
        let ok = match event {
            Event::StartElement { ns, name, qname, attrs, .. } => {
                self.node.ty = NODE_ELEMENT;
                // The scan has the element on its stack; the start tag's
                // own depth is one less.
                self.node.depth = depth.saturating_sub(1);
                // Past the '<', at the name.
                self.node.pos = pos + 1;
                self.node.empty = self.scan.empty_element();
                self.drop_end = self.node.empty;
                self.node.attrs = attrs;
                let named = self.set_node_names(&qname, &name, &ns, "");
                named && push(&mut self.open, (ns, qname, name))
            }
            Event::EndElement => {
                self.node.ty = NODE_END_ELEMENT;
                // The depth of the content it closes, not of the
                // element: one more than its start tag's.
                self.node.depth = depth + 1;
                // Past the '</', at the name.
                self.node.pos = pos + 2;
                let (ns, qname, name) = self.open.pop().unwrap_or_default();
                self.set_node_names(&qname, &name, &ns, "")
            }
            Event::Text(value) => {
                // A run that is all white space is its own node type,
                // inside the root element as well as outside it.
                self.node.ty = if value.trim().is_empty() { NODE_WHITESPACE } else { NODE_TEXT };
                self.node.depth = depth;
                self.node.pos = pos;
                self.set_node_names("", "", "", &value)
            }
            Event::CData(value) => {
                self.node.ty = NODE_CDATA;
                self.node.depth = depth;
                // Past the '<![CDATA[', at the content.
                self.node.pos = pos + 9;
                self.set_node_names("", "", "", &value)
            }
            Event::Comment(value) => {
                self.node.ty = NODE_COMMENT;
                self.node.depth = depth;
                // Past the '<!--', at the content.
                self.node.pos = pos + 4;
                self.set_node_names("", "", "", &value)
            }
            Event::Pi { target, data, data_line, data_pos } => {
                // The scan refuses an `xml` instruction anywhere but at
                // the start of the document, so this one is the XML
                // declaration.
                let declaration = target.eq_ignore_ascii_case("xml");
                self.node.ty = if declaration { NODE_XML_DECLARATION } else { NODE_PI };
                self.node.depth = depth;
                // Past the '<?', at the target.
                self.node.pos = pos + 2;
                if declaration {
                    self.node.attrs = decl_attrs(&data, data_line, data_pos);
                    self.set_node_names(&target, &target, "", "")
                } else {
                    self.set_node_names(&target, &target, "", &data)
                }
            }
            Event::End => {
                self.state = STATE_END_OF_FILE;
                return S_FALSE;
            }
        };
        if !ok {
            self.node = Node::default();
            self.state = STATE_ERROR;
            self.failed = E_OUTOFMEMORY;
            return E_OUTOFMEMORY;
        }
        // MaxElementDepth: the element that would stand deeper than it
        // allows is refused rather than read, and the reader is left in
        // the Error state. 0 is no limit at all (measured).
        if self.node.ty == NODE_ELEMENT
            && self.max_depth > 0
            && isize::try_from(self.node.depth).unwrap_or(isize::MAX) >= self.max_depth
        {
            // How deep the limit was, for a program stopped by one it
            // did not mean to set.
            record_kind(b"IXmlReader::Read(MaxElementDepth)", LEDGER_OTHER, self.max_depth as u64);
            self.node = Node { line, pos, ..Node::default() };
            self.attr = None;
            self.state = STATE_ERROR;
            self.failed = SC_E_MAXELEMENTDEPTH;
            return SC_E_MAXELEMENTDEPTH;
        }
        self.state = STATE_INTERACTIVE;
        S_OK
    }

    /// Where a string a getter answers with is and how long it is: the
    /// pool's strings are read here and nowhere else.
    fn parts(&self, s: &Wide) -> (*const u16, u32) {
        let units = match s {
            Wide::Pool(at) => match self.pool.get(*at).and_then(Wide::units) {
                Some(units) => units,
                None => &EMPTY,
            },
            other => other.units().unwrap_or(&EMPTY),
        };
        (units.as_ptr(), units.len().saturating_sub(1) as u32)
    }

    /// `s` as a string the reader hands out, the same pointer every time
    /// it is asked for: this image's own for the two names a namespace
    /// declaration is made of, and otherwise the pool's buffer for it,
    /// made once. None when out of memory.
    fn intern(&mut self, s: &str) -> Option<Wide> {
        if s.is_empty() {
            return Some(Wide::Static(&EMPTY));
        }
        if s == gala_xml::XMLNS_NS {
            return Some(Wide::Static(&XMLNS_NS_UNITS));
        }
        if s == "xmlns" {
            return Some(Wide::Static(&XMLNS_UNITS));
        }
        if let Some(at) = self.pool.iter().position(|kept| kept.is(s)) {
            return Some(Wide::Pool(at));
        }
        if self.pool.try_reserve(1).is_err() {
            return None;
        }
        let mut made = Wide::default();
        if !made.set(s) {
            return None;
        }
        self.pool.push(made);
        Some(Wide::Pool(self.pool.len() - 1))
    }

    /// The strings the getters answer with: the attribute the reader has
    /// moved to, or the node itself.
    fn names(&self) -> &Names {
        let at = if self.attr.is_some() { self.attr_names } else { self.node.names };
        self.kept.get(at).unwrap_or(&EMPTY_NAMES)
    }

    /// Where a getter finds these five strings, in the store that keeps
    /// them for as long as the input lasts. None when out of memory,
    /// which leaves every string already handed out where it is rather
    /// than freeing one a caller may still hold.
    fn keep(&mut self, names: Names) -> Option<usize> {
        // Index 0 is the empty one, so the first keep makes two places.
        let want = if self.kept.is_empty() { 2 } else { 1 };
        if self.kept.try_reserve(want).is_err() {
            return None;
        }
        if self.kept.is_empty() {
            self.kept.push(Names::default());
        }
        self.kept.push(names);
        Some(self.kept.len() - 1)
    }

    /// Keeps the node's own five strings, which its getters then answer
    /// with. False when out of memory.
    fn set_node_names(&mut self, qname: &str, local: &str, ns: &str, value: &str) -> bool {
        let mut names = Names::default();
        let (Some(q), Some(p), Some(l), Some(n)) = (
            self.intern(qname),
            self.intern(prefix_of(qname)),
            self.intern(local),
            self.intern(ns),
        ) else {
            return false;
        };
        names.qname = q;
        names.prefix = p;
        names.local = l;
        names.ns = n;
        if !names.value.set(value) {
            return false;
        }
        match self.keep(names) {
            Some(at) => {
                self.node.names = at;
                true
            }
            None => false,
        }
    }

    /// Moves to attribute `i`, whose strings the getters then answer
    /// with.
    fn move_to(&mut self, i: usize) -> HResult {
        let Some(a) = self.node.attrs.get(i) else {
            return S_FALSE;
        };
        let (qname, name, ns, value) =
            (a.qname.clone(), a.name.clone(), a.ns.clone(), a.value.clone());
        let mut names = Names::default();
        if !names.set_own(&qname, &name, &value) {
            return E_OUTOFMEMORY;
        }
        let Some(interned) = self.intern(&ns) else {
            return E_OUTOFMEMORY;
        };
        names.ns = interned;
        if ns == gala_xml::XMLNS_NS {
            // A default namespace declaration is named out of this image
            // as well as placed by it: `xmlns` is the same pointer in
            // every document (measured, `interning`).
            if name == "xmlns" {
                names.local = Wide::Static(&XMLNS_UNITS);
            }
            // And its value is the namespace it declares, which the
            // elements in it are answered for with that very pointer:
            // one string, not two of the same text. This is the identity
            // Word's package reader keeps -- it interns the value a
            // declaration gave it and looks the element's namespace up
            // by pointer, so two pointers leave it with the -1 it then
            // indexes its own table with (ROADMAP OF).
            let Some(declared) = self.intern(&value) else {
                return E_OUTOFMEMORY;
            };
            names.value = declared;
        }
        let Some(at) = self.keep(names) else {
            return E_OUTOFMEMORY;
        };
        self.attr_names = at;
        self.attr = Some(i);
        S_OK
    }

    /// The value the getters answer with is another one, so
    /// ReadValueChunk starts it over: every Read, every move to an
    /// attribute and every move back (measured -- a move back to an
    /// attribute already read in chunks hands it out again).
    fn restart_value(&mut self) {
        self.value_at = 0;
        self.value_whole = false;
    }

    /// Where the getters answer from: the attribute the reader has
    /// moved to, or the node itself. An attribute's own line and
    /// position, which Windows keeps per attribute and `gala_xml`'s
    /// scan now does too.
    fn line_position(&self) -> (u32, u32) {
        match self.attr.and_then(|i| self.node.attrs.get(i)) {
            Some(a) => (a.line, a.pos),
            None => (self.node.line, self.node.pos),
        }
    }
}

/// The XML declaration's pseudo-attributes (`version`, `encoding`,
/// `standalone`), which a reader hands out as the attributes of the
/// declaration node: its data as the scan read it, `name="value"`
/// pairs. `line` and `pos` are where that data starts, so each
/// pseudo-attribute is given the line and the column of its own name,
/// as Windows gives one (measured: `version` at position 7 of
/// `<?xml version="1.0" encoding="utf-8" standalone="yes"?>`).
///
/// A declaration gala's scanner accepted but cannot be read as pairs
/// yields none rather than failing the read: the scanner does not check
/// what a declaration says, which XmlLite does (it has codes of its own
/// for a declaration's version and encoding; none is measured).
fn decl_attrs(data: &str, line: u32, pos: u32) -> Vec<Attr> {
    let mut out = Vec::new();
    // Where `rest` starts, counted as the document counts characters.
    let mut at = (line, pos);
    let mut rest = data;
    loop {
        at = step_over(at, rest.len() - rest.trim_start().len(), rest);
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let Some((name, tail)) = rest.split_once('=') else {
            break;
        };
        // The name's own place, before the '=' and anything after it.
        let name_at = at;
        let tail = tail.trim_start();
        let Some(quote) = tail.chars().next() else {
            break;
        };
        if quote != '"' && quote != '\'' {
            break;
        }
        let Some((value, after)) = tail[1..].split_once(quote) else {
            break;
        };
        // Past `name`, the '=', the white space the value's quote was
        // found past, the quote, the value and the closing quote.
        at = step_over(at, rest.len() - after.len(), rest);
        let name = name.trim_end();
        let mut attr = Attr {
            ns: String::new(),
            name: String::new(),
            qname: String::new(),
            value: String::new(),
            line: name_at.0,
            pos: name_at.1,
        };
        // An attribute whose strings do not fit in memory is left out,
        // as is everything after it.
        if attr.name.try_reserve(name.len()).is_err()
            || attr.qname.try_reserve(name.len()).is_err()
            || attr.value.try_reserve(value.len()).is_err()
        {
            break;
        }
        attr.name.push_str(name);
        // A pseudo-attribute has no prefix, so the two are the same.
        attr.qname.push_str(name);
        attr.value.push_str(value);
        if !push(&mut out, attr) {
            break;
        }
        rest = after;
    }
    out
}

/// `at` moved over the first `bytes` bytes of `s`, as the document
/// counts a place: the line, and the character within it from 1.
fn step_over((mut line, mut pos): (u32, u32), bytes: usize, s: &str) -> (u32, u32) {
    for c in s[..bytes.min(s.len())].chars() {
        if c == '\n' {
            line += 1;
            pos = 1;
        } else {
            pos += 1;
        }
    }
    (line, pos)
}

// ---------------------------------------------------------------------
// The input stream.
// ---------------------------------------------------------------------

/// The input as a stream to read from: IStream, or ISequentialStream for
/// one that is no more than that. The reference the QueryInterface
/// gives is the caller's own object (a stream is not addrefed or
/// released, as Windows' reader does not), and the document is read
/// before SetInput returns, so the pointer is not kept.
fn stream_of(input: Obj) -> Result<Obj, HResult> {
    for iid in [&IID_ISTREAM, &IID_ISEQUENTIAL_STREAM] {
        let mut out: Obj = core::ptr::null_mut();
        // SAFETY: slot 0 of a COM object's vtable is QueryInterface, and
        // the IID and the output are ours.
        let hr = unsafe {
            let vtable = *(input as *const *const usize);
            let f: extern "system" fn(Obj, *const Guid, *mut Obj) -> HResult =
                core::mem::transmute(*vtable);
            f(input, iid, &mut out)
        };
        if hr >= 0 && !out.is_null() {
            return Ok(out);
        }
    }
    // An input that is not a stream: XmlLite also takes an
    // IXmlReaderInput (CreateXmlReaderInputWithEncodingName), which
    // gala does not make.
    record_kind(b"IXmlReader::SetInput(not a stream)", LEDGER_UNSUPPORTED, 0);
    Err(E_NOINTERFACE)
}

/// The document's bytes, read from the stream until it gives nothing
/// (ISequentialStream::Read, slot 3 of IStream's vtable too).
fn read_all(stream: Obj) -> Result<Vec<u8>, HResult> {
    /// What one read asks for, which is what XmlLite asks for
    /// (measured: 4000 bytes a read, however long the document). A
    /// document shorter than this is two reads: its bytes, then none.
    const CHUNK: usize = 4000;
    let mut bytes: Vec<u8> = Vec::new();
    loop {
        let had = bytes.len();
        if bytes.try_reserve(CHUNK).is_err() {
            return Err(E_OUTOFMEMORY);
        }
        bytes.resize(had + CHUNK, 0);
        let mut got: u32 = 0;
        // SAFETY: slot 3 is ISequentialStream::Read; the buffer holds
        // CHUNK bytes from `had` and the count is ours.
        let hr = unsafe {
            let vtable = *(stream as *const *const usize);
            let f: extern "system" fn(Obj, *mut u8, u32, *mut u32) -> HResult =
                core::mem::transmute(*vtable.add(3));
            f(stream, bytes.as_mut_ptr().add(had), CHUNK as u32, &mut got)
        };
        bytes.truncate(had + (got as usize).min(CHUNK));
        if hr < 0 {
            record_kind(b"IXmlReader::Read(stream read)", LEDGER_OTHER, hr as u32 as u64);
            return Err(hr);
        }
        if got == 0 {
            return Ok(bytes);
        }
    }
}

// ---------------------------------------------------------------------
// The object.
// ---------------------------------------------------------------------

/// `this` as the reader we handed out.
fn obj<'a>(this: Obj) -> &'a mut Reader {
    // SAFETY: a live reader of ours; a reader is used by one thread at a
    // time (XmlLite's own is not thread safe either).
    unsafe { &mut *(this as *mut Reader) }
}

/// CreateXmlReader: a reader with no input, whose read state is Closed
/// until one is set (measured).
#[unsafe(no_mangle)]
pub extern "system" fn CreateXmlReader(riid: *const Guid, out: *mut Obj, malloc: Obj) -> HResult {
    if out.is_null() || riid.is_null() {
        return E_POINTER;
    }
    put(out, core::ptr::null_mut());
    // SAFETY: the caller's IID.
    let iid = unsafe { *riid };
    if iid != IID_IXML_READER && iid != IID_IUNKNOWN {
        record_kind(b"CreateXmlReader(iid)", LEDGER_UNSUPPORTED, data1(&iid));
        return E_NOINTERFACE;
    }
    if !malloc.is_null() {
        // A caller's IMalloc: the reader allocates from gala's heap
        // instead, which the ledger says rather than leaving it to be
        // guessed at.
        record_kind(b"CreateXmlReader(IMalloc)", LEDGER_UNSUPPORTED, 0);
    }
    record_kind(b"CreateXmlReader", LEDGER_REACHED, 0);
    match try_box(Reader::new()) {
        Some(p) => {
            put(out, p.cast());
            S_OK
        }
        None => E_OUTOFMEMORY,
    }
}

extern "system" fn query_interface(this: Obj, riid: *const Guid, out: *mut Obj) -> HResult {
    if out.is_null() || riid.is_null() {
        return E_POINTER;
    }
    put(out, core::ptr::null_mut());
    // SAFETY: the caller's IID.
    let iid = unsafe { *riid };
    if iid != IID_IXML_READER && iid != IID_IUNKNOWN {
        record_kind(b"IXmlReader::QueryInterface(iid)", LEDGER_UNSUPPORTED, data1(&iid));
        return E_NOINTERFACE;
    }
    add_ref(this);
    put(out, this);
    S_OK
}

extern "system" fn add_ref(this: Obj) -> u32 {
    obj(this).refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn release(this: Obj) -> u32 {
    let left = obj(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // What the properties hold goes back first: the objects outlive
        // the reader, and the reader's references do not.
        let r = obj(this);
        release_of(r.multi_language);
        release_of(r.resolver);
        release_of(r.stream);
        // SAFETY: the last reference; nothing uses the object after.
        unsafe { free_box(this as *mut Reader) };
    }
    left
}

extern "system" fn set_input(this: Obj, input: Obj) -> HResult {
    let r = obj(this);
    r.reset();
    r.restart_value();
    if input.is_null() {
        // SetInput(NULL) gives the input up. The reader is Initial, as
        // one given a stream is, and has nothing to read (measured).
        r.state = STATE_INITIAL;
        return S_OK;
    }
    let stream = match stream_of(input) {
        Ok(stream) => stream,
        Err(hr) => return hr,
    };
    // The stream is kept and not read: see `Reader::stream`. The
    // reference QueryInterface gave is the one the reader holds.
    r.stream = stream;
    r.scan = if r.fragment() { Scan::new().allow_fragment() } else { Scan::new() };
    r.has_input = true;
    r.state = STATE_INITIAL;
    S_OK
}

/// The document, out of the stream SetInput kept, where a read needs it;
/// `Ok(())` where there is nothing to take (it has been taken already,
/// or the input was given up). The bytes a program handed over are
/// recorded here, where they are read: the writer records the bytes it
/// hands over, and without this a program that read a document and then
/// called it corrupt could not be told from one that never got the
/// bytes.
///
/// Everything the whole document costs -- the bytes, the decoded text --
/// is taken at once, where XmlLite takes 4000 bytes at a time as the
/// caller walks: the difference a program can see is how much of its
/// stream has been read part way through a document, and the test
/// measures both counts.
fn take_input(r: &mut Reader) -> Result<(), HResult> {
    if r.stream.is_null() || r.stream_read {
        return Ok(());
    }
    // Taken once, whatever comes of it: a stream that refused to be read
    // is not asked again, since the read state answers for it from here
    // on. The reference stays with the input (see `Reader::stream_read`).
    r.stream_read = true;
    // The strings of the document before this one are not freed here
    // either, nor anywhere short of the reader's own release: Windows'
    // reader hands out pointers into a buffer it writes over in place,
    // so a pointer a program kept stays readable memory for as long as
    // the reader lives, whatever it reads next. gala allocates a name
    // at a time, so matching that means keeping them -- an experiment
    // for the run, measured in ARCHITECTURE "xmllite".
    let bytes = read_all(r.stream)?;
    record_kind(b"IXmlReader::Read(the document's bytes)", LEDGER_REACHED, bytes.len() as u64);
    r.input_bytes = bytes.len();
    match gala_xml::decode(&bytes) {
        Ok(text) => r.text = text,
        // Bytes that are not the encoding they are taken for: the input
        // is taken all the same, and this read is what answers for them
        // (measured).
        Err(e) => r.pending = Some(e),
    }
    Ok(())
}

extern "system" fn get_property(this: Obj, property: u32, value: *mut isize) -> HResult {
    if value.is_null() {
        return E_INVALIDARG;
    }
    let r = obj(this);
    let v = match property {
        PROP_MULTI_LANGUAGE | PROP_XML_RESOLVER => {
            let held = if property == PROP_MULTI_LANGUAGE { r.multi_language } else { r.resolver };
            // The pointer goes back with a reference of its own: what
            // GetProperty hands out is the caller's to release
            // (measured).
            add_ref_of(held);
            held as isize
        }
        PROP_CONFORMANCE_LEVEL => r.level,
        PROP_RANDOM_ACCESS => r.random_access,
        PROP_DTD_PROCESSING => r.dtd,
        PROP_READ_STATE => r.state,
        PROP_MAX_ELEMENT_DEPTH => r.max_depth,
        PROP_MAX_ENTITY_EXPANSION => r.max_entity,
        _ => {
            record_kind(
                b"IXmlReader::GetProperty(property)",
                LEDGER_NOT_IMPLEMENTED,
                u64::from(property),
            );
            return E_NOTIMPL;
        }
    };
    put(value, v);
    S_OK
}

extern "system" fn set_property(this: Obj, property: u32, value: isize) -> HResult {
    let r = obj(this);
    if property > PROP_MAX_ENTITY_EXPANSION {
        // The property and the value it was given, as one detail.
        let detail = (u64::from(property) << 32) | (value as u64 & 0xffff_ffff);
        record_kind(b"IXmlReader::SetProperty(property)", LEDGER_UNSUPPORTED, detail);
        return E_NOTIMPL;
    }
    // ReadState is the reader's own, and once a read has happened
    // nothing is a program's to set: the properties are set up to the
    // first read, and free again where the reader has not read yet, has
    // been refused a document, or is past its end (measured).
    if property == PROP_READ_STATE || r.state == STATE_INTERACTIVE {
        return E_ACCESSDENIED;
    }
    match property {
        PROP_MULTI_LANGUAGE | PROP_XML_RESOLVER => {
            let given = value as Obj;
            // The reference on the new object is taken before the old
            // one goes back: the same object set twice must not fall to
            // nothing in between.
            add_ref_of(given);
            let held = if property == PROP_MULTI_LANGUAGE {
                &mut r.multi_language
            } else {
                &mut r.resolver
            };
            let old = core::mem::replace(held, given);
            release_of(old);
            if property == PROP_MULTI_LANGUAGE && !given.is_null() {
                // Kept and never asked anything: where gala's decoder
                // does not know an encoding, Windows asks this object
                // for the character set, so a document in one is
                // refused here and read there.
                record_kind(b"IXmlReader::SetProperty(MultiLanguage)", LEDGER_UNSUPPORTED, 0);
            }
            S_OK
        }
        // The level the next read reads at, as it was set: Auto stays
        // Auto, and reads as Fragment does.
        PROP_CONFORMANCE_LEVEL => match value {
            LEVEL_AUTO | LEVEL_FRAGMENT | LEVEL_DOCUMENT => {
                r.level = value;
                S_OK
            }
            // Outside the enumeration: refused, and the old level stays
            // (measured).
            _ => E_INVALIDARG,
        },
        PROP_RANDOM_ACCESS => {
            r.random_access = value;
            S_OK
        }
        // A DTD is not parsed, and a program that asks for one is
        // told so under the name it asked by: Parse is a whole
        // document type declaration -- a DocumentType node, entity
        // expansion and the attributes an ATTLIST gives their values
        // (IsDefault true), measured on Windows -- and gala's scanner
        // reads none of it. Its own row rather than the general one,
        // because this is the limit a program asked for and not a
        // property nobody has implemented (ROADMAP OF, ARCHITECTURE
        // "xmllite").
        PROP_DTD_PROCESSING => match value {
            DTD_PROHIBIT => {
                r.dtd = value;
                S_OK
            }
            DTD_PARSE => {
                record_kind(b"IXmlReader::SetProperty(DtdProcessing Parse)", LEDGER_UNSUPPORTED, 0);
                E_NOTIMPL
            }
            _ => E_INVALIDARG,
        },
        PROP_MAX_ELEMENT_DEPTH => {
            r.max_depth = value;
            S_OK
        }
        PROP_MAX_ENTITY_EXPANSION => {
            // Kept and read back, and nothing enforces it -- which is
            // what Windows' reader does with it too (measured: four
            // against two entities worth six characters each expands
            // both).
            r.max_entity = value;
            S_OK
        }
        _ => E_NOTIMPL,
    }
}

extern "system" fn read(this: Obj, ty: *mut u32) -> HResult {
    let r = obj(this);
    // The document is taken from the stream here, at the first read that
    // needs it, and a stream that refuses to be read answers that read.
    if let Err(hr) = take_input(r) {
        r.state = STATE_ERROR;
        r.failed = hr;
        put(ty, NODE_NONE);
        return hr;
    }
    let hr = if !r.has_input {
        // A reader that has no input: XmlLite faults here, so there is
        // no behaviour to match and gala answers that there is nothing.
        S_FALSE
    } else if r.pending.is_some() {
        // An input that did not decode is answered by this read.
        r.refuse_input()
    } else {
        match r.state {
            // Past the end: nothing more, every time it is asked.
            STATE_CLOSED | STATE_END_OF_FILE => S_FALSE,
            // A document that was refused answers the same code again.
            STATE_ERROR => r.failed,
            _ => r.step(),
        }
    };
    // The document, named by the element it opens with: the row the
    // bytes left says how much arrived and this says what it was.
    if hr == S_OK && !r.named && r.node.ty == NODE_ELEMENT {
        r.named = true;
        // The element the read made is the one the scan has on its
        // stack, where its names are still text.
        let says = match r.open.first() {
            Some((ns, qname, _)) if !ns.is_empty() => {
                alloc::format!("<{qname}> of {} bytes in {ns}", r.input_bytes)
            }
            Some((_, qname, _)) => alloc::format!("<{qname}> of {} bytes", r.input_bytes),
            None => alloc::format!("of {} bytes", r.input_bytes),
        };
        record_head("IXmlReader::Read(the document)", &says, LEDGER_REACHED, r.input_bytes as u64);
    }
    put(ty, r.node.ty);
    hr
}

extern "system" fn get_node_type(this: Obj, ty: *mut u32) -> HResult {
    let r = obj(this);
    let t = if r.attr.is_some() { NODE_ATTRIBUTE } else { r.node.ty };
    put(ty, t);
    // None is not a node, but which answer that is depends on the read
    // state and not on the node type. A reader that never had an input
    // and one that has read to the end answer S_FALSE; a read that
    // failed answers its own code to every later ask; and a reader that
    // has its input and has not read yet answers S_OK with None, the
    // same as one standing on a node. That last state is the one Word's
    // package reader asks in -- it asks for the node type, the prefix,
    // the namespace, to move to the element and whether the element is
    // empty, all before its first Read -- and S_FALSE there tells a
    // program its input was not taken, which is the one answer a
    // package reader cannot go on from. All five measured
    // (`user/xmllite_test`, `states`).
    match r.state {
        STATE_CLOSED | STATE_END_OF_FILE => S_FALSE,
        STATE_ERROR => r.failed,
        _ => S_OK,
    }
}

extern "system" fn move_to_first_attribute(this: Obj) -> HResult {
    let r = obj(this);
    r.restart_value();
    r.move_to(0)
}

extern "system" fn move_to_next_attribute(this: Obj) -> HResult {
    let r = obj(this);
    r.restart_value();
    let next = r.attr.map_or(0, |i| i + 1);
    r.move_to(next)
}

extern "system" fn move_to_attribute_by_name(
    this: Obj,
    local: *const u16,
    ns: *const u16,
) -> HResult {
    let r = obj(this);
    let Some(local) = text(local) else {
        return E_INVALIDARG;
    };
    // No namespace asked for means the attributes in none, which is
    // where an unprefixed attribute is.
    let ns = text(ns).unwrap_or_default();
    r.restart_value();
    let found = r.node.attrs.iter().position(|a| a.name == local && a.ns == ns);
    match found {
        Some(i) => r.move_to(i),
        None => S_FALSE,
    }
}

extern "system" fn move_to_element(this: Obj) -> HResult {
    let r = obj(this);
    if r.attr.take().is_none() {
        // Not on an attribute: nothing to go back from.
        return S_FALSE;
    }
    // The element's own value again, from its start.
    r.restart_value();
    S_OK
}

/// One of the four name getters: the string of the attribute the reader
/// has moved to, or of the node itself. Each slot is a function of its
/// own rather than a macro's expansion, so that the generator reading
/// this file's `extern "system" fn`s finds every one of them (`cargo
/// xtask gen-trace`).
fn name_of(this: Obj, out: *mut *const u16, len: *mut u32, of: fn(&Names) -> &Wide) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let r = obj(this);
    let (p, n) = r.parts(of(r.names()));
    put(out, p);
    put(len, n);
    S_OK
}

extern "system" fn get_qualified_name(this: Obj, out: *mut *const u16, len: *mut u32) -> HResult {
    name_of(this, out, len, |n| &n.qname)
}

extern "system" fn get_namespace_uri(this: Obj, out: *mut *const u16, len: *mut u32) -> HResult {
    name_of(this, out, len, |n| &n.ns)
}

extern "system" fn get_local_name(this: Obj, out: *mut *const u16, len: *mut u32) -> HResult {
    name_of(this, out, len, |n| &n.local)
}

extern "system" fn get_prefix(this: Obj, out: *mut *const u16, len: *mut u32) -> HResult {
    name_of(this, out, len, |n| &n.prefix)
}

/// GetValue: what is left of the value from where ReadValueChunk has
/// got to, and the whole of it when no chunk has been read (measured).
/// It does not move that cursor -- a second GetValue answers the same
/// again -- but it hands the value out whole, so every later
/// ReadValueChunk on this node answers S_FALSE: the two are alternative
/// ways of reading one value, not two readers of it.
extern "system" fn get_value(this: Obj, out: *mut *const u16, len: *mut u32) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let r = obj(this);
    r.value_whole = true;
    let (whole, n) = r.parts(&r.names().value);
    let at = r.value_at.min(n as usize);
    // SAFETY: `at` units into a NUL-terminated string of at least that
    // many units, so the result is still NUL-terminated.
    let p = unsafe { whole.add(at) };
    put(out, p);
    put(len, n - at as u32);
    S_OK
}

/// ReadValueChunk: up to `len` UTF-16 units of the value from where the
/// last chunk stopped, and S_FALSE having read nothing once it is
/// exhausted. All of it measured on Windows (`user/xmllite_test`):
///
/// - a chunk size of 0 is S_OK having read nothing, and leaves the
///   cursor where it was;
/// - a surrogate pair is one character and is never split -- a call
///   with room for only its first half writes neither and stops short,
///   so the next call hands the pair over whole;
/// - a node with no value (an element, an end tag), a reader with no
///   input, one past the end and one that refused its document all
///   answer S_FALSE, which falls out of there being no value to read
///   rather than being tested for;
/// - a value GetValue has handed out whole answers S_FALSE as well, and
///   moving to another attribute or reading the next node starts over.
///
/// A NULL buffer with room asked for is gala's own answer
/// (E_INVALIDARG): Windows faults on it, and a fault is not a contract
/// worth copying.
extern "system" fn read_value_chunk(this: Obj, buf: *mut u16, len: u32, read: *mut u32) -> HResult {
    let r = obj(this);
    put(read, 0);
    if len == 0 {
        // Room for nothing is read as nothing, and the cursor stays.
        return S_OK;
    }
    if buf.is_null() {
        return E_INVALIDARG;
    }
    if r.value_whole {
        return S_FALSE;
    }
    let (base, units) = r.parts(&r.names().value);
    let total = units as usize;
    let at = r.value_at.min(total);
    let mut n = (total - at).min(len as usize);
    // Stop before a pair this chunk has room for only half of.
    // SAFETY: unit `at + n - 1` of `total` the value holds.
    if n > 0 && at + n < total && is_high_surrogate(unsafe { *base.add(at + n - 1) }) {
        n -= 1;
    }
    if n == 0 {
        return S_FALSE;
    }
    // SAFETY: the caller's buffer holds `len` units and `n` is at most
    // that; the source is `n` units from `at` of the `total` the value
    // holds, which is this reader's own memory and so does not overlap
    // the caller's buffer.
    unsafe { core::ptr::copy_nonoverlapping(base.add(at), buf, n) };
    r.value_at = at + n;
    put(read, n as u32);
    S_OK
}

/// The first half of a surrogate pair.
fn is_high_surrogate(unit: u16) -> bool {
    (0xd800..0xdc00).contains(&unit)
}

/// GetBaseUri: the empty string, which is what Windows answers for a
/// reader whose input is a stream (measured: S_OK, length 0) -- and
/// gala's reader is only ever given a stream, never a URI to resolve
/// against. An empty string rather than a refusal because a caller
/// reads the pointer it was handed: a method that answered E_NOTIMPL
/// and left that pointer alone would be read through, and the
/// uninitialized value there is a crash in the program rather than a
/// gap in the ledger.
extern "system" fn get_base_uri(_this: Obj, out: *mut *const u16, len: *mut u32) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    put(out, EMPTY.as_ptr());
    put(len, 0);
    S_OK
}

extern "system" fn is_default(_this: Obj) -> i32 {
    // An attribute a DTD gave its value, and a DTD is never parsed.
    0
}

extern "system" fn is_empty_element(this: Obj) -> i32 {
    i32::from(obj(this).node.empty)
}

extern "system" fn get_line_number(this: Obj, line: *mut u32) -> HResult {
    put(line, obj(this).line_position().0);
    S_OK
}

extern "system" fn get_line_position(this: Obj, position: *mut u32) -> HResult {
    put(position, obj(this).line_position().1);
    S_OK
}

extern "system" fn get_attribute_count(this: Obj, count: *mut u32) -> HResult {
    put(count, obj(this).node.attrs.len() as u32);
    S_OK
}

extern "system" fn get_depth(this: Obj, depth: *mut u32) -> HResult {
    let r = obj(this);
    // An attribute is one deeper than the element it is on.
    put(depth, if r.attr.is_some() { r.node.depth + 1 } else { r.node.depth });
    S_OK
}

extern "system" fn is_eof(this: Obj) -> i32 {
    i32::from(obj(this).state == STATE_END_OF_FILE)
}

// IXmlReader's twenty-six methods, as the ledger spells them and so as
// a `trace_from=` value names them. This DLL's slots are named in
// snake_case, so each names its own method rather than deriving it from
// a prefix, and a slot no directive explains fails `cargo xtask
// gen-trace` -- which is how a method added to the vtable cannot be
// left untraced. QueryInterface, AddRef and Release are not wrapped:
// every program calls them on every object and they say nothing about
// what it is trying to do.
// gen-trace fn set_input IXmlReader::SetInput
// gen-trace fn get_property IXmlReader::GetProperty
// gen-trace fn set_property IXmlReader::SetProperty
// gen-trace fn read IXmlReader::Read
// gen-trace fn get_node_type IXmlReader::GetNodeType
// gen-trace fn move_to_first_attribute IXmlReader::MoveToFirstAttribute
// gen-trace fn move_to_next_attribute IXmlReader::MoveToNextAttribute
// gen-trace fn move_to_attribute_by_name IXmlReader::MoveToAttributeByName
// gen-trace fn move_to_element IXmlReader::MoveToElement
// gen-trace fn get_qualified_name IXmlReader::GetQualifiedName
// gen-trace fn get_namespace_uri IXmlReader::GetNamespaceUri
// gen-trace fn get_local_name IXmlReader::GetLocalName
// gen-trace fn get_prefix IXmlReader::GetPrefix
// gen-trace fn get_value IXmlReader::GetValue
// gen-trace fn read_value_chunk IXmlReader::ReadValueChunk
// gen-trace fn get_base_uri IXmlReader::GetBaseUri
// gen-trace fn is_default IXmlReader::IsDefault
// gen-trace fn is_empty_element IXmlReader::IsEmptyElement
// gen-trace fn get_line_number IXmlReader::GetLineNumber
// gen-trace fn get_line_position IXmlReader::GetLinePosition
// gen-trace fn get_attribute_count IXmlReader::GetAttributeCount
// gen-trace fn get_depth IXmlReader::GetDepth
// gen-trace fn is_eof IXmlReader::IsEOF
/// IXmlReader's vtable, in xmllite.h's order (`user/xmllite_test` calls
/// every slot by its number).
static READER_VTABLE: VTable<26> = VTable([
    query_interface as *const (),
    add_ref as *const (),
    release as *const (),
    traced::set_input as *const (),
    traced::get_property as *const (),
    traced::set_property as *const (),
    traced::read as *const (),
    traced::get_node_type as *const (),
    traced::move_to_first_attribute as *const (),
    traced::move_to_next_attribute as *const (),
    traced::move_to_attribute_by_name as *const (),
    traced::move_to_element as *const (),
    traced::get_qualified_name as *const (),
    traced::get_namespace_uri as *const (),
    traced::get_local_name as *const (),
    traced::get_prefix as *const (),
    traced::get_value as *const (),
    traced::read_value_chunk as *const (),
    traced::get_base_uri as *const (),
    traced::is_default as *const (),
    traced::is_empty_element as *const (),
    traced::get_line_number as *const (),
    traced::get_line_position as *const (),
    traced::get_attribute_count as *const (),
    traced::get_depth as *const (),
    traced::is_eof as *const (),
]);

// ==== generated by `cargo xtask gen-trace`: do not edit ====
/// The wrapper of every vtable slot of this module: each records
/// the first call that reaches its method, and every call at all
/// once `trace_from=` has armed one (`cargo xtask gen-trace`).
pub(crate) mod traced {
    use super::*;
    /// IXmlReader::GetAttributeCount, traced.
    pub(super) extern "system" fn get_attribute_count(this: Obj, count: *mut u32) -> HResult {
        crate::traced!(b"IXmlReader::GetAttributeCount", [this, count]);
        let answer = super::get_attribute_count(this, count);
        crate::answered_status!(b"IXmlReader::GetAttributeCount", answer);
        answer
    }
    /// IXmlReader::GetBaseUri, traced.
    pub(super) extern "system" fn get_base_uri(
        _this: Obj,
        out: *mut *const u16,
        len: *mut u32,
    ) -> HResult {
        crate::traced!(b"IXmlReader::GetBaseUri", [_this, out, len]);
        let answer = super::get_base_uri(_this, out, len);
        crate::answered_status!(b"IXmlReader::GetBaseUri", answer);
        answer
    }
    /// IXmlReader::GetDepth, traced.
    pub(super) extern "system" fn get_depth(this: Obj, depth: *mut u32) -> HResult {
        crate::traced!(b"IXmlReader::GetDepth", [this, depth]);
        let answer = super::get_depth(this, depth);
        crate::answered_status!(b"IXmlReader::GetDepth", answer);
        answer
    }
    /// IXmlReader::GetLineNumber, traced.
    pub(super) extern "system" fn get_line_number(this: Obj, line: *mut u32) -> HResult {
        crate::traced!(b"IXmlReader::GetLineNumber", [this, line]);
        let answer = super::get_line_number(this, line);
        crate::answered_status!(b"IXmlReader::GetLineNumber", answer);
        answer
    }
    /// IXmlReader::GetLinePosition, traced.
    pub(super) extern "system" fn get_line_position(this: Obj, position: *mut u32) -> HResult {
        crate::traced!(b"IXmlReader::GetLinePosition", [this, position]);
        let answer = super::get_line_position(this, position);
        crate::answered_status!(b"IXmlReader::GetLinePosition", answer);
        answer
    }
    /// IXmlReader::GetLocalName, traced.
    pub(super) extern "system" fn get_local_name(
        this: Obj,
        out: *mut *const u16,
        len: *mut u32,
    ) -> HResult {
        crate::traced!(b"IXmlReader::GetLocalName", [this, out, len]);
        let answer = super::get_local_name(this, out, len);
        crate::answered_status!(b"IXmlReader::GetLocalName", answer);
        answer
    }
    /// IXmlReader::GetNamespaceUri, traced.
    pub(super) extern "system" fn get_namespace_uri(
        this: Obj,
        out: *mut *const u16,
        len: *mut u32,
    ) -> HResult {
        crate::traced!(b"IXmlReader::GetNamespaceUri", [this, out, len]);
        let answer = super::get_namespace_uri(this, out, len);
        crate::answered_status!(b"IXmlReader::GetNamespaceUri", answer);
        answer
    }
    /// IXmlReader::GetNodeType, traced.
    pub(super) extern "system" fn get_node_type(this: Obj, ty: *mut u32) -> HResult {
        crate::traced!(b"IXmlReader::GetNodeType", [this, ty]);
        let answer = super::get_node_type(this, ty);
        crate::answered_status!(b"IXmlReader::GetNodeType", answer);
        answer
    }
    /// IXmlReader::GetPrefix, traced.
    pub(super) extern "system" fn get_prefix(
        this: Obj,
        out: *mut *const u16,
        len: *mut u32,
    ) -> HResult {
        crate::traced!(b"IXmlReader::GetPrefix", [this, out, len]);
        let answer = super::get_prefix(this, out, len);
        crate::answered_status!(b"IXmlReader::GetPrefix", answer);
        answer
    }
    /// IXmlReader::GetProperty, traced.
    pub(super) extern "system" fn get_property(
        this: Obj,
        property: u32,
        value: *mut isize,
    ) -> HResult {
        crate::traced!(b"IXmlReader::GetProperty", [this, property, value]);
        let answer = super::get_property(this, property, value);
        crate::answered_status!(b"IXmlReader::GetProperty", answer);
        answer
    }
    /// IXmlReader::GetQualifiedName, traced.
    pub(super) extern "system" fn get_qualified_name(
        this: Obj,
        out: *mut *const u16,
        len: *mut u32,
    ) -> HResult {
        crate::traced!(b"IXmlReader::GetQualifiedName", [this, out, len]);
        let answer = super::get_qualified_name(this, out, len);
        crate::answered_status!(b"IXmlReader::GetQualifiedName", answer);
        answer
    }
    /// IXmlReader::GetValue, traced.
    pub(super) extern "system" fn get_value(
        this: Obj,
        out: *mut *const u16,
        len: *mut u32,
    ) -> HResult {
        crate::traced!(b"IXmlReader::GetValue", [this, out, len]);
        let answer = super::get_value(this, out, len);
        crate::answered_status!(b"IXmlReader::GetValue", answer);
        answer
    }
    /// IXmlReader::IsDefault, traced.
    pub(super) extern "system" fn is_default(_this: Obj) -> i32 {
        crate::traced!(b"IXmlReader::IsDefault", [_this]);
        let answer = super::is_default(_this);
        crate::answered_call!(b"IXmlReader::IsDefault", answer);
        answer
    }
    /// IXmlReader::IsEmptyElement, traced.
    pub(super) extern "system" fn is_empty_element(this: Obj) -> i32 {
        crate::traced!(b"IXmlReader::IsEmptyElement", [this]);
        let answer = super::is_empty_element(this);
        crate::answered_call!(b"IXmlReader::IsEmptyElement", answer);
        answer
    }
    /// IXmlReader::IsEOF, traced.
    pub(super) extern "system" fn is_eof(this: Obj) -> i32 {
        crate::traced!(b"IXmlReader::IsEOF", [this]);
        let answer = super::is_eof(this);
        crate::answered_call!(b"IXmlReader::IsEOF", answer);
        answer
    }
    /// IXmlReader::MoveToAttributeByName, traced.
    pub(super) extern "system" fn move_to_attribute_by_name(
        this: Obj,
        local: *const u16,
        ns: *const u16,
    ) -> HResult {
        crate::traced!(b"IXmlReader::MoveToAttributeByName", [this, local, ns]);
        let answer = super::move_to_attribute_by_name(this, local, ns);
        crate::answered_status!(b"IXmlReader::MoveToAttributeByName", answer);
        answer
    }
    /// IXmlReader::MoveToElement, traced.
    pub(super) extern "system" fn move_to_element(this: Obj) -> HResult {
        crate::traced!(b"IXmlReader::MoveToElement", [this]);
        let answer = super::move_to_element(this);
        crate::answered_status!(b"IXmlReader::MoveToElement", answer);
        answer
    }
    /// IXmlReader::MoveToFirstAttribute, traced.
    pub(super) extern "system" fn move_to_first_attribute(this: Obj) -> HResult {
        crate::traced!(b"IXmlReader::MoveToFirstAttribute", [this]);
        let answer = super::move_to_first_attribute(this);
        crate::answered_status!(b"IXmlReader::MoveToFirstAttribute", answer);
        answer
    }
    /// IXmlReader::MoveToNextAttribute, traced.
    pub(super) extern "system" fn move_to_next_attribute(this: Obj) -> HResult {
        crate::traced!(b"IXmlReader::MoveToNextAttribute", [this]);
        let answer = super::move_to_next_attribute(this);
        crate::answered_status!(b"IXmlReader::MoveToNextAttribute", answer);
        answer
    }
    /// IXmlReader::Read, traced.
    pub(super) extern "system" fn read(this: Obj, ty: *mut u32) -> HResult {
        crate::traced!(b"IXmlReader::Read", [this, ty]);
        let answer = super::read(this, ty);
        crate::answered_status!(b"IXmlReader::Read", answer);
        answer
    }
    /// IXmlReader::ReadValueChunk, traced.
    pub(super) extern "system" fn read_value_chunk(
        this: Obj,
        buf: *mut u16,
        len: u32,
        read: *mut u32,
    ) -> HResult {
        crate::traced!(b"IXmlReader::ReadValueChunk", [this, buf, len, read]);
        let answer = super::read_value_chunk(this, buf, len, read);
        crate::answered_status!(b"IXmlReader::ReadValueChunk", answer);
        answer
    }
    /// IXmlReader::SetInput, traced.
    pub(super) extern "system" fn set_input(this: Obj, input: Obj) -> HResult {
        crate::traced!(b"IXmlReader::SetInput", [this, input]);
        let answer = super::set_input(this, input);
        crate::answered_status!(b"IXmlReader::SetInput", answer);
        answer
    }
    /// IXmlReader::SetProperty, traced.
    pub(super) extern "system" fn set_property(this: Obj, property: u32, value: isize) -> HResult {
        crate::traced!(b"IXmlReader::SetProperty", [this, property, value]);
        let answer = super::set_property(this, property, value);
        crate::answered_status!(b"IXmlReader::SetProperty", answer);
        answer
    }
}
