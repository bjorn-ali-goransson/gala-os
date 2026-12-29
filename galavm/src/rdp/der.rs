//! The little of DER that CredSSP's messages, MCS's connection and a
//! certificate need.

pub const INTEGER: u8 = 2;
pub const BIT_STRING: u8 = 3;
pub const OCTETS: u8 = 4;
pub const SEQUENCE: u8 = 0x30;

/// The tag of the context's field `n`.
pub const fn context(n: u8) -> u8 {
    0xa0 | n
}

/// One element: tag, length, the parts one after another.
pub fn element(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let n: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = vec![tag];
    let bytes = (n as u32).to_be_bytes();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (4 - skip) as u8);
        out.extend(&bytes[skip..]);
    }
    parts.iter().for_each(|p| out.extend(*p));
    out
}

/// A non-negative INTEGER.
pub fn integer(n: u32) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(3);
    let pad: &[u8] = if bytes[skip] & 0x80 != 0 { &[0] } else { &[] };
    element(INTEGER, &[pad, &bytes[skip..]])
}

/// The length at the start of `at` (after a tag), and its own size; None:
/// malformed, or not all there.
fn length(at: &[u8]) -> Option<(usize, usize)> {
    let first = *at.first()?;
    if first < 0x80 {
        return Some((first.into(), 1));
    }
    let n = usize::from(first & 0x7f);
    if !(1..=4).contains(&n) {
        return None;
    }
    let len = at.get(1..1 + n)?.iter().fold(0, |l, b| l << 8 | usize::from(*b));
    Some((len, 1 + n))
}

/// How long the element that begins with `start` is, once its length is
/// there.
pub fn whole(start: &[u8]) -> Option<usize> {
    let (len, size) = length(start.get(1..)?)?;
    Some(1 + size + len)
}

/// Takes the next element of `from` if its tag is `tag`: its contents.
pub fn take<'a>(from: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    if *from.first()? != tag {
        return None;
    }
    let (len, size) = length(&from[1..])?;
    let rest = &from[1 + size..];
    let (contents, rest) = rest.split_at_checked(len)?;
    *from = rest;
    Some(contents)
}

/// An INTEGER's value, taken from `from`.
pub fn take_integer(from: &mut &[u8]) -> Option<u32> {
    let b = take(from, INTEGER)?;
    (1..=5).contains(&b.len()).then(|| b.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_and_back() {
        assert_eq!(integer(5), [2, 1, 5]);
        assert_eq!(integer(0), [2, 1, 0]);
        assert_eq!(integer(0xc000_006d), [2, 5, 0, 0xc0, 0, 0, 0x6d]);
        for len in [0, 127, 128, 255, 256, 70000] {
            let e = element(OCTETS, &[&vec![7; len]]);
            assert_eq!(whole(&e), Some(e.len()));
            assert_eq!(take(&mut &e[..], OCTETS).map(<[u8]>::len), Some(len));
            assert_eq!(take(&mut &e[..e.len() - 1], OCTETS), None);
        }
        assert_eq!(take_integer(&mut &integer(0xc000_006d)[..]), Some(0xc000_006d));
        assert_eq!(whole(&[0x30]), None);
    }
}
