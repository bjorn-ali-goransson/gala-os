//! Names (ACPI 6.5, 20.2.2 "Name Objects Encoding"): a NameSeg is four
//! characters, a lead character (`A`-`Z`, `_`) and three more (`A`-`Z`,
//! `0`-`9`, `_`), short names padded with `_`. A NameString is an
//! optional root (`\`) or parent prefixes (`^`), then one segment, a dual
//! name (0x2e and two), a multi name (0x2f, a count and that many) or
//! the null name (0x00).

use crate::error::ErrorKind;
use core::fmt;

pub const ROOT_CHAR: u8 = b'\\';
pub const PARENT_PREFIX: u8 = b'^';
pub const DUAL_NAME_PREFIX: u8 = 0x2e;
pub const MULTI_NAME_PREFIX: u8 = 0x2f;
pub const NULL_NAME: u8 = 0x00;

/// The most segments a name may have here (real tables use a handful).
pub const MAX_SEGMENTS: usize = 16;

pub type Seg = [u8; 4];

pub fn is_lead_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b == b'_'
}

pub fn is_name_char(b: u8) -> bool {
    is_lead_char(b) || b.is_ascii_digit()
}

/// Whether `b` starts a NameString.
pub fn starts_name(b: u8) -> bool {
    is_lead_char(b) || matches!(b, ROOT_CHAR | PARENT_PREFIX | DUAL_NAME_PREFIX | MULTI_NAME_PREFIX)
}

/// A segment as text (its padding kept, as tables write it).
pub struct SegText(pub Seg);

impl fmt::Display for SegText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &b in &self.0 {
            let c = if is_name_char(b) { b as char } else { '?' };
            write!(f, "{c}")?;
        }
        Ok(())
    }
}

/// A NameString as decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamePath {
    pub absolute: bool,
    /// How many `^` prefixes.
    pub parents: u8,
    pub segs: [Seg; MAX_SEGMENTS],
    pub len: u8,
}

impl NamePath {
    pub const NULL: NamePath =
        NamePath { absolute: false, parents: 0, segs: [[0; 4]; MAX_SEGMENTS], len: 0 };

    pub fn segments(&self) -> &[Seg] {
        &self.segs[..usize::from(self.len)]
    }

    pub fn is_null(&self) -> bool {
        self.len == 0
    }

    /// The last segment (what a definition names), or zeroes.
    pub fn last(&self) -> Seg {
        self.segments().last().copied().unwrap_or([0; 4])
    }

    /// A one-segment relative name: the only kind the search rules
    /// (ACPI 6.5, 5.3 "Namespace Search Rules") look for in the scopes
    /// above.
    pub fn searches_up(&self) -> bool {
        !self.absolute && self.parents == 0 && self.len == 1
    }

    /// Parses a name written as ASL does (`\_SB.PCI0`, `^^FOO`, `_STA`).
    pub fn parse_text(text: &str) -> Result<NamePath, ErrorKind> {
        let mut p = NamePath::NULL;
        let mut s = text.as_bytes();
        if let Some((&ROOT_CHAR, rest)) = s.split_first() {
            p.absolute = true;
            s = rest;
        }
        while let Some((&PARENT_PREFIX, rest)) = s.split_first() {
            p.parents = p.parents.checked_add(1).ok_or(ErrorKind::BadName)?;
            s = rest;
        }
        if s.is_empty() {
            return Ok(p);
        }
        for part in s.split(|&b| b == b'.') {
            if part.is_empty() || part.len() > 4 || !is_lead_char(part[0]) {
                return Err(ErrorKind::BadName);
            }
            let mut seg = [b'_'; 4];
            for (i, &b) in part.iter().enumerate() {
                if !is_name_char(b) {
                    return Err(ErrorKind::BadName);
                }
                seg[i] = b;
            }
            p.push(seg)?;
        }
        Ok(p)
    }

    pub fn push(&mut self, seg: Seg) -> Result<(), ErrorKind> {
        let i = usize::from(self.len);
        if i >= MAX_SEGMENTS {
            return Err(ErrorKind::NameTooLong);
        }
        self.segs[i] = seg;
        self.len += 1;
        Ok(())
    }
}

impl fmt::Display for NamePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.absolute {
            f.write_str("\\")?;
        }
        for _ in 0..self.parents {
            f.write_str("^")?;
        }
        for (i, s) in self.segments().iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{}", SegText(*s))?;
        }
        Ok(())
    }
}

/// Decodes a NameString at `at` in `code`: the name and the offset after it.
pub fn decode(code: &[u8], mut at: usize) -> Result<(NamePath, usize), ErrorKind> {
    let mut p = NamePath::NULL;
    let byte = |i: usize| code.get(i).copied().ok_or(ErrorKind::Truncated);
    if byte(at)? == ROOT_CHAR {
        p.absolute = true;
        at += 1;
    } else {
        while byte(at)? == PARENT_PREFIX {
            p.parents = p.parents.checked_add(1).ok_or(ErrorKind::BadName)?;
            at += 1;
        }
    }
    let count = match byte(at)? {
        NULL_NAME => return Ok((p, at + 1)),
        DUAL_NAME_PREFIX => {
            at += 1;
            2
        }
        MULTI_NAME_PREFIX => {
            let n = byte(at + 1)?;
            at += 2;
            usize::from(n)
        }
        b if is_lead_char(b) => 1,
        _ => return Err(ErrorKind::BadName),
    };
    for _ in 0..count {
        let s = code.get(at..at + 4).ok_or(ErrorKind::Truncated)?;
        if !is_lead_char(s[0]) || !s[1..].iter().all(|&b| is_name_char(b)) {
            return Err(ErrorKind::BadName);
        }
        p.push([s[0], s[1], s[2], s[3]])?;
        at += 4;
    }
    Ok((p, at))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_decode() {
        let (p, end) = decode(b"\\_SB_", 0).unwrap();
        assert!(p.absolute);
        assert_eq!(p.segments(), &[*b"_SB_"]);
        assert_eq!(end, 5);
        let (p, end) = decode(b"^^\x2eABCDEFGH", 0).unwrap();
        assert_eq!(p.parents, 2);
        assert_eq!(p.segments(), &[*b"ABCD", *b"EFGH"]);
        assert_eq!(end, 11);
        let (p, end) = decode(b"\\\x2f\x03_SB_PCI0LPCB", 0).unwrap();
        assert_eq!(p.len, 3);
        assert_eq!(end, 15);
        let (p, end) = decode(b"\x00", 0).unwrap();
        assert!(p.is_null());
        assert_eq!(end, 1);
        assert_eq!(decode(b"AB", 0), Err(ErrorKind::Truncated));
        assert_eq!(decode(b"1ABC", 0), Err(ErrorKind::BadName));
        assert!(decode(b"\x2f\x20", 0).is_err());
    }

    #[test]
    fn names_from_text() {
        let p = NamePath::parse_text("\\_SB.PCI0.LPC").unwrap();
        assert_eq!(p.segments(), &[*b"_SB_", *b"PCI0", *b"LPC_"]);
        assert_eq!(alloc::format!("{p}"), "\\_SB_.PCI0.LPC_");
        assert!(NamePath::parse_text("\\_SB.1X").is_err());
        assert!(NamePath::parse_text("_STA").unwrap().searches_up());
    }
}
