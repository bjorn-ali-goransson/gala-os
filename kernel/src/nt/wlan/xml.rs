//! The little XML a WLAN profile is (ROADMAP WF layer 2; ARCHITECTURE
//! "Wireless interfaces and wlanapi"): parsed straight from the UTF-16
//! wlanapi.dll passes (WlanSetProfile's strProfileXml, WlanConnect's
//! temporary profile) into a flat tree of elements with their text, and
//! written back as UTF-16 (WlanGetProfile's answer).
//!
//! What it takes is XML 1.0's element structure: a declaration and
//! processing instructions, comments, elements with attributes (read past:
//! the profile schema's only one is the root's `xmlns`), character data
//! with the five predefined entities and character references, CDATA
//! sections. A document type declaration is refused (a profile has none,
//! and entity definitions are how XML parsers get attacked). Names keep
//! their prefix out: `<p:name>` is `name`, as the default namespace the
//! schema uses makes every profile's names. Everything is bounded (nodes,
//! depth, text), and allocation is fallible: a profile is a program's
//! input and may be anything.

use alloc::vec::Vec;

use crate::mm::heap::TryVec;

/// Elements in one document, and how deep they nest.
const NODES_MAX: usize = 512;
const DEPTH_MAX: usize = 32;

/// Why a document was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XmlError {
    /// Not well-formed (or a construct refused: a DOCTYPE).
    Malformed,
    /// Past a bound.
    TooBig,
    /// No memory for it.
    NoMemory,
}

/// One element: its local name (a range of the input), its parent and
/// the character data directly inside it.
pub struct Node {
    name: (usize, usize),
    pub parent: usize,
    pub text: Vec<u16>,
}

/// A parsed document: element 0 is the root.
pub struct Doc<'a> {
    src: &'a [u16],
    pub nodes: Vec<Node>,
}

const fn u(c: u8) -> u16 {
    c as u16
}

fn is_space(c: u16) -> bool {
    matches!(c, 0x20 | 0x09 | 0x0a | 0x0d)
}

fn starts(s: &[u16], at: usize, pat: &str) -> bool {
    let n = pat.len();
    at + n <= s.len() && s[at..at + n].iter().zip(pat.bytes()).all(|(&a, b)| a == u(b))
}

fn find(s: &[u16], from: usize, pat: &str) -> Option<usize> {
    (from..s.len()).find(|&i| starts(s, i, pat))
}

/// Whether `units` are the ASCII text `ascii`.
pub fn eq_ascii(units: &[u16], ascii: &str) -> bool {
    units.len() == ascii.len() && units.iter().zip(ascii.bytes()).all(|(&a, b)| a == u(b))
}

/// `units` without the white space around it.
pub fn trim(units: &[u16]) -> &[u16] {
    let start = units.iter().position(|&c| !is_space(c)).unwrap_or(units.len());
    let end = units.iter().rposition(|&c| !is_space(c)).map_or(start, |e| e + 1);
    &units[start..end]
}

/// The entity or character reference at `s[at]` (an `&`): the character
/// and where the reference ends.
fn reference(s: &[u16], at: usize) -> Result<(u32, usize), XmlError> {
    let end = (at..s.len().min(at + 12)).find(|&i| s[i] == u(b';')).ok_or(XmlError::Malformed)?;
    let body = &s[at + 1..end];
    let named = [("lt", '<'), ("gt", '>'), ("amp", '&'), ("quot", '"'), ("apos", '\'')];
    if let Some(&(_, c)) = named.iter().find(|(n, _)| eq_ascii(body, n)) {
        return Ok((c as u32, end + 1));
    }
    let (digits, radix) = match body {
        [h, x, rest @ ..] if *h == u(b'#') && (*x == u(b'x') || *x == u(b'X')) => (rest, 16),
        [h, rest @ ..] if *h == u(b'#') => (rest, 10),
        _ => return Err(XmlError::Malformed),
    };
    if digits.is_empty() {
        return Err(XmlError::Malformed);
    }
    let mut v: u32 = 0;
    for &d in digits {
        let digit = char::from_u32(d.into()).and_then(|c| c.to_digit(radix));
        v = v.checked_mul(radix).and_then(|v| v.checked_add(digit?)).ok_or(XmlError::Malformed)?;
    }
    // XML's Char production: no NUL, no surrogates, nothing past U+10FFFF.
    if v == 0 || char::from_u32(v).is_none() {
        return Err(XmlError::Malformed);
    }
    Ok((v, end + 1))
}

fn push_char(text: &mut Vec<u16>, c: u32) -> Result<(), XmlError> {
    let mut units = [0u16; 2];
    let c = char::from_u32(c).ok_or(XmlError::Malformed)?;
    text.try_extend_from_slice(c.encode_utf16(&mut units)).map_err(|_| XmlError::NoMemory)
}

/// The text of one element is bounded too: a profile's longest is a
/// key's hex.
const TEXT_MAX: usize = 4096;

fn append(text: &mut Vec<u16>, units: &[u16]) -> Result<(), XmlError> {
    if text.len() + units.len() > TEXT_MAX {
        return Err(XmlError::TooBig);
    }
    text.try_extend_from_slice(units).map_err(|_| XmlError::NoMemory)
}

impl<'a> Doc<'a> {
    /// Parses a whole document.
    pub fn parse(src: &'a [u16]) -> Result<Doc<'a>, XmlError> {
        let mut doc = Doc { src, nodes: Vec::new() };
        let mut stack: [usize; DEPTH_MAX] = [0; DEPTH_MAX];
        let mut depth = 0;
        let mut rooted = false;
        let mut at = 0;
        // A byte order mark.
        if src.first() == Some(&0xfeff) {
            at = 1;
        }
        while at < src.len() {
            if src[at] != u(b'<') {
                let end = (at..src.len()).find(|&i| src[i] == u(b'<')).unwrap_or(src.len());
                if depth == 0 {
                    // Outside the root only white space.
                    if !src[at..end].iter().all(|&c| is_space(c)) {
                        return Err(XmlError::Malformed);
                    }
                } else {
                    let node = stack[depth - 1];
                    let mut i = at;
                    while i < end {
                        if src[i] == u(b'&') {
                            let (c, next) = reference(src, i)?;
                            if doc.nodes[node].text.len() >= TEXT_MAX {
                                return Err(XmlError::TooBig);
                            }
                            push_char(&mut doc.nodes[node].text, c)?;
                            i = next;
                        } else {
                            let run = (i..end).find(|&j| src[j] == u(b'&')).unwrap_or(end);
                            append(&mut doc.nodes[node].text, &src[i..run])?;
                            i = run;
                        }
                    }
                }
                at = end;
            } else if starts(src, at, "<?") {
                at = find(src, at + 2, "?>").ok_or(XmlError::Malformed)? + 2;
            } else if starts(src, at, "<!--") {
                at = find(src, at + 4, "-->").ok_or(XmlError::Malformed)? + 3;
            } else if starts(src, at, "<![CDATA[") {
                let end = find(src, at + 9, "]]>").ok_or(XmlError::Malformed)?;
                if depth == 0 {
                    return Err(XmlError::Malformed);
                }
                append(&mut doc.nodes[stack[depth - 1]].text, &src[at + 9..end])?;
                at = end + 3;
            } else if starts(src, at, "<!") {
                // A DOCTYPE: refused.
                return Err(XmlError::Malformed);
            } else if starts(src, at, "</") {
                let close =
                    (at..src.len()).find(|&i| src[i] == u(b'>')).ok_or(XmlError::Malformed)?;
                let name = trim(&src[at + 2..close]);
                if depth == 0 {
                    return Err(XmlError::Malformed);
                }
                let open = &doc.nodes[stack[depth - 1]];
                if doc.raw_name(open) != name {
                    return Err(XmlError::Malformed);
                }
                depth -= 1;
                at = close + 1;
            } else {
                // A start tag: its name, then attributes up to `>` or `/>`.
                let name_start = at + 1;
                let mut i = name_start;
                while i < src.len() && !is_space(src[i]) && src[i] != u(b'>') && src[i] != u(b'/') {
                    i += 1;
                }
                if i == name_start || i >= src.len() {
                    return Err(XmlError::Malformed);
                }
                let name_end = i;
                let empty;
                loop {
                    while i < src.len() && is_space(src[i]) {
                        i += 1;
                    }
                    match src.get(i) {
                        Some(&c) if c == u(b'>') => {
                            empty = false;
                            i += 1;
                            break;
                        }
                        Some(&c) if c == u(b'/') && src.get(i + 1) == Some(&u(b'>')) => {
                            empty = true;
                            i += 2;
                            break;
                        }
                        Some(_) => i = Self::attribute(src, i)?,
                        None => return Err(XmlError::Malformed),
                    }
                }
                if depth == 0 && rooted {
                    // A second root.
                    return Err(XmlError::Malformed);
                }
                if doc.nodes.len() >= NODES_MAX || depth >= DEPTH_MAX {
                    return Err(XmlError::TooBig);
                }
                let parent = if depth == 0 { usize::MAX } else { stack[depth - 1] };
                let node = Node { name: (name_start, name_end), parent, text: Vec::new() };
                doc.nodes.try_push(node).map_err(|_| XmlError::NoMemory)?;
                rooted = true;
                if !empty {
                    stack[depth] = doc.nodes.len() - 1;
                    depth += 1;
                }
                at = i;
            }
        }
        if depth != 0 || !rooted {
            return Err(XmlError::Malformed);
        }
        Ok(doc)
    }

    /// One attribute (`name="value"` or with single quotes) from `at`;
    /// where it ends.
    fn attribute(src: &[u16], mut at: usize) -> Result<usize, XmlError> {
        let start = at;
        while at < src.len() && !is_space(src[at]) && src[at] != u(b'=') {
            if src[at] == u(b'>') || src[at] == u(b'<') || src[at] == u(b'/') {
                return Err(XmlError::Malformed);
            }
            at += 1;
        }
        if at == start {
            return Err(XmlError::Malformed);
        }
        while at < src.len() && is_space(src[at]) {
            at += 1;
        }
        if src.get(at) != Some(&u(b'=')) {
            return Err(XmlError::Malformed);
        }
        at += 1;
        while at < src.len() && is_space(src[at]) {
            at += 1;
        }
        let quote = *src.get(at).ok_or(XmlError::Malformed)?;
        if quote != u(b'"') && quote != u(b'\'') {
            return Err(XmlError::Malformed);
        }
        let end = (at + 1..src.len()).find(|&i| src[i] == quote).ok_or(XmlError::Malformed)?;
        if src[at + 1..end].contains(&u(b'<')) {
            return Err(XmlError::Malformed);
        }
        Ok(end + 1)
    }

    fn raw_name(&self, n: &Node) -> &[u16] {
        &self.src[n.name.0..n.name.1]
    }

    /// An element's local name (without its prefix).
    pub fn name(&self, node: usize) -> &[u16] {
        let raw = self.raw_name(&self.nodes[node]);
        match raw.iter().position(|&c| c == u(b':')) {
            Some(colon) => &raw[colon + 1..],
            None => raw,
        }
    }

    /// The first child of `parent` called `name`.
    pub fn child(&self, parent: usize, name: &str) -> Option<usize> {
        self.children(parent).find(|&i| eq_ascii(self.name(i), name))
    }

    /// The children of `parent`, in document order.
    pub fn children(&self, parent: usize) -> impl Iterator<Item = usize> + '_ {
        (parent + 1..self.nodes.len()).filter(move |&i| self.nodes[i].parent == parent)
    }

    /// The text of `node` without the white space around it.
    pub fn text(&self, node: usize) -> &[u16] {
        trim(&self.nodes[node].text)
    }

    /// The element `path` names from `from` (each step its first child of
    /// that name).
    pub fn path(&self, from: usize, path: &[&str]) -> Option<usize> {
        path.iter().try_fold(from, |at, name| self.child(at, name))
    }
}

/// UTF-16 being written: an XML document's text, fallibly.
pub struct Writer {
    pub out: Vec<u16>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer { out: Vec::new() }
    }

    /// Markup, written as it is.
    pub fn raw(&mut self, ascii: &str) -> Result<(), XmlError> {
        self.out.try_reserve(ascii.len()).map_err(|_| XmlError::NoMemory)?;
        for b in ascii.bytes() {
            let _ = self.out.try_push(u(b));
        }
        Ok(())
    }

    /// Character data, escaped.
    pub fn text(&mut self, units: &[u16]) -> Result<(), XmlError> {
        for &c in units {
            let escaped = match c {
                0x26 => "&amp;",
                0x3c => "&lt;",
                0x3e => "&gt;",
                0x22 => "&quot;",
                0x27 => "&apos;",
                _ => {
                    self.out.try_push(c).map_err(|_| XmlError::NoMemory)?;
                    continue;
                }
            };
            self.raw(escaped)?;
        }
        Ok(())
    }

    /// `<name>text</name>` on its own line, `indent` tabs in.
    pub fn element(&mut self, indent: usize, name: &str, text: &[u16]) -> Result<(), XmlError> {
        self.open(indent, name)?;
        self.text(text)?;
        self.raw("</")?;
        self.raw(name)?;
        self.raw(">\r\n")
    }

    /// `<name>text</name>` for ASCII text.
    pub fn element_ascii(&mut self, indent: usize, name: &str, text: &str) -> Result<(), XmlError> {
        self.open(indent, name)?;
        self.raw(text)?;
        self.raw("</")?;
        self.raw(name)?;
        self.raw(">\r\n")
    }

    fn open(&mut self, indent: usize, name: &str) -> Result<(), XmlError> {
        for _ in 0..indent {
            self.raw("\t")?;
        }
        self.raw("<")?;
        self.raw(name)?;
        self.raw(">")
    }

    /// `<name>` on its own line.
    pub fn start(&mut self, indent: usize, name: &str) -> Result<(), XmlError> {
        self.open(indent, name)?;
        self.raw("\r\n")
    }

    /// `</name>` on its own line.
    pub fn end(&mut self, indent: usize, name: &str) -> Result<(), XmlError> {
        for _ in 0..indent {
            self.raw("\t")?;
        }
        self.raw("</")?;
        self.raw(name)?;
        self.raw(">\r\n")
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_macros)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn s(units: &[u16]) -> alloc::string::String {
        alloc::string::String::from_utf16(units).unwrap()
    }

    #[test]
    fn a_profile_shaped_document_parses() {
        let src = w("\u{feff}<?xml version=\"1.0\"?>\r\n<!-- c --><WLANProfile \
             xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\
             <name>a &amp; b&#x21;</name><SSIDConfig><SSID><name>x</name></SSID>\
             </SSIDConfig><MSM><security/></MSM><k><![CDATA[<raw>]]></k></WLANProfile>  ");
        let d = Doc::parse(&src).unwrap();
        assert!(eq_ascii(d.name(0), "WLANProfile"));
        assert_eq!(s(d.text(d.child(0, "name").unwrap())), "a & b!");
        let ssid = d.path(0, &["SSIDConfig", "SSID", "name"]).unwrap();
        assert_eq!(s(d.text(ssid)), "x");
        assert!(d.path(0, &["MSM", "security"]).is_some());
        assert_eq!(s(d.text(d.child(0, "k").unwrap())), "<raw>");
    }

    #[test]
    fn prefixes_are_not_part_of_the_name() {
        let src = w("<p:a xmlns:p='u'><p:b>t</p:b></p:a>");
        let d = Doc::parse(&src).unwrap();
        assert!(eq_ascii(d.name(0), "a"));
        assert_eq!(s(d.text(d.child(0, "b").unwrap())), "t");
    }

    #[test]
    fn malformed_documents_are_refused() {
        for bad in [
            "",
            "text",
            "<a>",
            "<a></b>",
            "<a/><b/>",
            "<a>&bogus;</a>",
            "<a>&#0;</a>",
            "<a>&#xd800;</a>",
            "<!DOCTYPE a><a/>",
            "<a x=1/>",
            "<a x='1/>",
            "<a><!-- open</a>",
            "</a>",
            "<a>x</a>y",
        ] {
            assert_eq!(Doc::parse(&w(bad)).err(), Some(XmlError::Malformed), "{bad:?}");
        }
    }

    #[test]
    fn bounds_hold() {
        let deep = "<a>".repeat(DEPTH_MAX + 1);
        assert_eq!(Doc::parse(&w(&deep)).err(), Some(XmlError::TooBig));
        let long = alloc::format!("<a>{}</a>", "x".repeat(TEXT_MAX + 1));
        assert_eq!(Doc::parse(&w(&long)).err(), Some(XmlError::TooBig));
    }

    #[test]
    fn the_writer_escapes_text() {
        let mut out = Writer::new();
        out.element(1, "name", &w("a<b&\"c'")).unwrap();
        assert_eq!(s(&out.out), "\t<name>a&lt;b&amp;&quot;c&apos;</name>\r\n");
    }
}
