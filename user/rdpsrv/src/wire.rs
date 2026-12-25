//! Byte-level helpers: a reader over a received PDU (little- and
//! big-endian integers, BER and PER fields as T.125 and T.124 use them in
//! RDP's connection sequence) and the matching writers.

use alloc::vec::Vec;

/// Why a PDU was refused: a short text for the log (`rdp:` lines).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error(pub &'static str);

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

pub type Result<T> = core::result::Result<T, Error>;

/// A cursor over received bytes; every read is bounds-checked.
pub struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, at: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.at
    }

    pub fn position(&self) -> usize {
        self.at
    }

    pub fn rest(&self) -> &'a [u8] {
        &self.data[self.at..]
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end =
            self.at.checked_add(n).filter(|&e| e <= self.data.len()).ok_or(Error("truncated"))?;
        let b = &self.data[self.at..end];
        self.at = end;
        Ok(b)
    }

    pub fn skip(&mut self, n: usize) -> Result<()> {
        self.bytes(n).map(|_| ())
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u16_be(&mut self) -> Result<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A BER length (X.690 8.1.3: short form, or 0x81/0x82 and one or two
    /// bytes).
    pub fn ber_length(&mut self) -> Result<usize> {
        let first = self.u8()?;
        Ok(match first {
            0..=0x7f => usize::from(first),
            0x81 => usize::from(self.u8()?),
            0x82 => usize::from(self.u16_be()?),
            0x83 => {
                let b = self.bytes(3)?;
                (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2])
            }
            _ => return Err(Error("BER length too long")),
        })
    }

    /// A BER TLV with tag byte `tag`: its contents.
    pub fn ber_tlv(&mut self, tag: u8) -> Result<&'a [u8]> {
        if self.u8()? != tag {
            return Err(Error("unexpected BER tag"));
        }
        let n = self.ber_length()?;
        self.bytes(n)
    }

    /// The next BER TLV, whatever its tag: (tag, contents).
    pub fn ber_any(&mut self) -> Result<(u8, &'a [u8])> {
        let tag = self.u8()?;
        let n = self.ber_length()?;
        Ok((tag, self.bytes(n)?))
    }

    /// A PER length (X.691 10.9: one byte, or 0x80 | the high bits and a
    /// second byte).
    pub fn per_length(&mut self) -> Result<usize> {
        let first = self.u8()?;
        if first & 0x80 == 0 {
            Ok(usize::from(first))
        } else {
            Ok((usize::from(first & 0x7f) << 8) | usize::from(self.u8()?))
        }
    }
}

/// A BER INTEGER's contents as an unsigned value (at most 8 bytes).
pub fn ber_uint(contents: &[u8]) -> Result<u64> {
    if contents.is_empty() || contents.len() > 9 {
        return Err(Error("bad BER integer"));
    }
    Ok(contents.iter().fold(0u64, |v, &b| (v << 8) | u64::from(b)))
}

/// Appends a BER length.
pub fn put_ber_length(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else if n < 0x1_0000 {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    } else {
        out.extend_from_slice(&[0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
}

/// Appends a BER TLV.
pub fn put_ber(out: &mut Vec<u8>, tag: u8, contents: &[u8]) {
    out.push(tag);
    put_ber_length(out, contents.len());
    out.extend_from_slice(contents);
}

/// A BER (DER) INTEGER's contents for `v` (the shortest two's
/// complement form; `v` as a 32-bit signed value when `signed32`).
pub fn ber_int_contents(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let (b, next) = (bytes[start], bytes[start + 1]);
        if (b == 0 && next & 0x80 == 0) || (b == 0xff && next & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    bytes[start..].to_vec()
}

/// Appends a PER length.
pub fn put_per_length(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
    } else {
        out.extend_from_slice(&[0x80 | (n >> 8) as u8, n as u8]);
    }
}

pub fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub fn put_u16_be(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Reads a UTF-16LE string of `bytes` (a terminating NUL, and anything
/// after one, dropped) into `out` as UTF-16 units.
pub fn utf16(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .take_while(|&c| c != 0)
        .collect()
}

/// UTF-16 units as text for the log (unpaired surrogates as U+FFFD).
pub fn text(units: &[u16]) -> alloc::string::String {
    char::decode_utf16(units.iter().copied()).map(|c| c.unwrap_or('\u{fffd}')).collect()
}
