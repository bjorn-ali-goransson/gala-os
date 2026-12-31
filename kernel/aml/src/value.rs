//! AML's data (ACPI 6.5, 19.3.5 "ASL Data Types") and the conversions
//! between them (19.3.5.7 "Data Type Conversion Rules"). Integers are 64
//! bits wide in a definition block of revision 2 or later and 32 bits in
//! one of revision 0 or 1 (`wide`): every result is cut to the width of
//! the block whose code made it.

use crate::NodeId;
use crate::error::ErrorKind;
use crate::mem::{MemResult, TryPush, copy_bytes, try_box};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// The largest buffer, string or package the interpreter makes (a table
/// asking for more is broken or hostile; real ones stay far below).
pub const MAX_OBJECT: usize = 1 << 20;

#[derive(Debug, Default, PartialEq, Eq)]
pub enum Value {
    #[default]
    Uninit,
    Integer(u64),
    /// Its bytes without the terminating NUL.
    String(Vec<u8>),
    Buffer(Vec<u8>),
    Package(Vec<Value>),
    /// An object reference (RefOf, Index, CondRefOf, a name in a package,
    /// a device or other object that is not data).
    Ref(Ref),
}

/// Where a reference starts.
#[derive(Debug, PartialEq, Eq)]
pub enum Base {
    /// A named object.
    Node(NodeId),
    /// A method's local or argument (`frame` the call's serial number,
    /// so a reference that outlives its call is found stale).
    Local {
        frame: u32,
        index: u8,
    },
    Arg {
        frame: u32,
        index: u8,
    },
    /// A value no name holds (Index of a temporary).
    Temp(Box<[Value; 1]>),
}

/// The deepest chain of Index a reference keeps.
pub const MAX_PATH: usize = 4;

/// An object reference: its base, then the elements Index chose in it
/// (`path[..depth]`: a package's element, then that one's element, the
/// last of which may be a buffer's or string's byte).
#[derive(Debug, PartialEq, Eq)]
pub struct Ref {
    pub base: Base,
    pub path: [usize; MAX_PATH],
    pub depth: u8,
}

impl Ref {
    pub fn to(base: Base) -> Ref {
        Ref { base, path: [0; MAX_PATH], depth: 0 }
    }

    pub fn node(id: NodeId) -> Ref {
        Ref::to(Base::Node(id))
    }

    pub fn indices(&self) -> &[usize] {
        &self.path[..usize::from(self.depth)]
    }

    /// The reference to element `index` of what this one refers to.
    pub fn element(mut self, index: usize) -> Result<Ref, ErrorKind> {
        let d = usize::from(self.depth);
        if d >= MAX_PATH {
            return Err(ErrorKind::TooDeep);
        }
        self.path[d] = index;
        self.depth += 1;
        Ok(self)
    }

    pub fn try_clone(&self) -> MemResult<Ref> {
        let base = match &self.base {
            Base::Node(n) => Base::Node(*n),
            Base::Local { frame, index } => Base::Local { frame: *frame, index: *index },
            Base::Arg { frame, index } => Base::Arg { frame: *frame, index: *index },
            Base::Temp(v) => Base::Temp(try_box(v[0].try_clone()?)?),
        };
        Ok(Ref { base, path: self.path, depth: self.depth })
    }
}

/// ObjectType's numbers (19.6.97 "ObjectType").
pub mod object_type {
    pub const UNINIT: u64 = 0;
    pub const INTEGER: u64 = 1;
    pub const STRING: u64 = 2;
    pub const BUFFER: u64 = 3;
    pub const PACKAGE: u64 = 4;
    pub const FIELD_UNIT: u64 = 5;
    pub const DEVICE: u64 = 6;
    pub const EVENT: u64 = 7;
    pub const METHOD: u64 = 8;
    pub const MUTEX: u64 = 9;
    pub const REGION: u64 = 10;
    pub const POWER_RESOURCE: u64 = 11;
    pub const PROCESSOR: u64 = 12;
    pub const THERMAL_ZONE: u64 = 13;
    pub const BUFFER_FIELD: u64 = 14;
    pub const DEBUG: u64 = 16;
}

pub fn mask(v: u64, wide: bool) -> u64 {
    if wide { v } else { v & 0xffff_ffff }
}

pub fn ones(wide: bool) -> u64 {
    mask(u64::MAX, wide)
}

impl Value {
    pub fn try_clone(&self) -> MemResult<Value> {
        Ok(match self {
            Value::Uninit => Value::Uninit,
            Value::Integer(v) => Value::Integer(*v),
            Value::String(s) => Value::String(copy_bytes(s)?),
            Value::Buffer(b) => Value::Buffer(copy_bytes(b)?),
            Value::Package(p) => {
                let mut out = Vec::new();
                out.try_reserve_exact(p.len()).map_err(|_| ErrorKind::OutOfMemory)?;
                for e in p {
                    out.try_push(e.try_clone()?)?;
                }
                Value::Package(out)
            }
            Value::Ref(r) => Value::Ref(r.try_clone()?),
        })
    }

    pub fn string(s: &[u8]) -> MemResult<Value> {
        Ok(Value::String(copy_bytes(s)?))
    }

    pub fn type_number(&self) -> u64 {
        match self {
            Value::Uninit => object_type::UNINIT,
            Value::Integer(_) => object_type::INTEGER,
            Value::String(_) => object_type::STRING,
            Value::Buffer(_) => object_type::BUFFER,
            Value::Package(_) => object_type::PACKAGE,
            Value::Ref(_) => object_type::UNINIT,
        }
    }

    pub fn as_integer(&self) -> Option<u64> {
        match self {
            Value::Integer(v) => Some(*v),
            _ => None,
        }
    }

    /// The implicit conversion to an integer (19.3.5.7): a buffer's first
    /// bytes (8, or 4 when narrow) little-endian; a string's hexadecimal
    /// digits up to the first that is not one.
    pub fn to_integer(&self, wide: bool) -> Result<u64, ErrorKind> {
        match self {
            Value::Integer(v) => Ok(mask(*v, wide)),
            Value::Buffer(b) => Ok(mask(le_integer(b, if wide { 8 } else { 4 }), wide)),
            Value::String(s) => Ok(mask(hex_prefix(s), wide)),
            _ => Err(ErrorKind::WrongType),
        }
    }

    /// ToInteger (19.6.140): as the implicit conversion, but a string is
    /// decimal unless it starts with `0x`.
    pub fn to_integer_explicit(&self, wide: bool) -> Result<u64, ErrorKind> {
        match self {
            Value::String(s) => {
                let s = trim_spaces(s);
                if let Some(hex) = s.strip_prefix(b"0x").or_else(|| s.strip_prefix(b"0X")) {
                    Ok(mask(hex_prefix(hex), wide))
                } else {
                    let mut v: u64 = 0;
                    for &c in s.iter().take_while(|c| c.is_ascii_digit()) {
                        v = v.wrapping_mul(10).wrapping_add(u64::from(c - b'0'));
                    }
                    Ok(mask(v, wide))
                }
            }
            other => other.to_integer(wide),
        }
    }

    /// The implicit conversion to a buffer: an integer's 8 (4) bytes, a
    /// string's characters with its NUL (none for the empty string).
    pub fn to_buffer(&self, wide: bool) -> Result<Vec<u8>, ErrorKind> {
        match self {
            Value::Integer(v) => {
                let bytes = mask(*v, wide).to_le_bytes();
                copy_bytes(&bytes[..if wide { 8 } else { 4 }])
            }
            Value::Buffer(b) => copy_bytes(b),
            Value::String(s) => {
                let mut b = Vec::new();
                b.try_reserve_exact(s.len() + 1).map_err(|_| ErrorKind::OutOfMemory)?;
                for &c in s {
                    b.try_push(c)?;
                }
                if !s.is_empty() {
                    b.try_push(0)?;
                }
                Ok(b)
            }
            _ => Err(ErrorKind::WrongType),
        }
    }

    /// The implicit conversion to a string: an integer's hexadecimal
    /// digits (16, or 8 when narrow), a buffer's bytes as ToHexString
    /// writes them.
    pub fn to_string(&self, wide: bool) -> Result<Vec<u8>, ErrorKind> {
        match self {
            Value::String(s) => copy_bytes(s),
            Value::Integer(v) => {
                let mut out = Vec::new();
                let digits = if wide { 16 } else { 8 };
                push_hex(&mut out, mask(*v, wide), digits)?;
                Ok(out)
            }
            Value::Buffer(b) => hex_string_of_buffer(b),
            _ => Err(ErrorKind::WrongType),
        }
    }
}

fn trim_spaces(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(s.len());
    &s[start..]
}

pub fn le_integer(b: &[u8], max: usize) -> u64 {
    b.iter().take(max).enumerate().fold(0, |v, (i, &x)| v | u64::from(x) << (8 * i))
}

fn hex_prefix(s: &[u8]) -> u64 {
    let mut v: u64 = 0;
    for &c in trim_spaces(s) {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => break,
        };
        v = v.wrapping_shl(4) | u64::from(d);
    }
    v
}

pub fn push_hex(out: &mut Vec<u8>, v: u64, digits: u32) -> MemResult<()> {
    for i in (0..digits).rev() {
        let d = ((v >> (4 * i)) & 0xf) as u8;
        out.try_push(if d < 10 { b'0' + d } else { b'A' + d - 10 })?;
    }
    Ok(())
}

pub fn push_decimal(out: &mut Vec<u8>, mut v: u64) -> MemResult<()> {
    let mut digits = [0u8; 20];
    let mut n = 0;
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for &d in digits[..n].iter().rev() {
        out.try_push(d)?;
    }
    Ok(())
}

/// `0x12,0x34`: ToHexString's form of a buffer.
pub fn hex_string_of_buffer(b: &[u8]) -> MemResult<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve(b.len() * 5).map_err(|_| ErrorKind::OutOfMemory)?;
    for (i, &x) in b.iter().enumerate() {
        if i > 0 {
            out.try_push(b',')?;
        }
        out.try_push(b'0')?;
        out.try_push(b'x')?;
        push_hex(&mut out, u64::from(x), 2)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions() {
        assert_eq!(Value::Buffer(alloc::vec![1, 2, 3, 4, 5]).to_integer(false), Ok(0x0403_0201));
        assert_eq!(Value::Buffer(alloc::vec![1, 2, 3, 4, 5]).to_integer(true), Ok(0x05_0403_0201));
        assert_eq!(Value::String(b"1aZ".to_vec()).to_integer(true), Ok(0x1a));
        assert_eq!(Value::String(b"123".to_vec()).to_integer_explicit(true), Ok(123));
        assert_eq!(Value::String(b"0x123".to_vec()).to_integer_explicit(true), Ok(0x123));
        assert_eq!(Value::Integer(0x1_0000_0001).to_integer(false), Ok(1));
        assert_eq!(Value::String(b"AB".to_vec()).to_buffer(true).unwrap(), b"AB\0");
        assert_eq!(Value::String(alloc::vec![]).to_buffer(true).unwrap(), b"");
        assert_eq!(Value::Integer(0xab).to_string(false).unwrap(), b"000000AB");
        assert_eq!(Value::Buffer(alloc::vec![1, 0xfe]).to_string(true).unwrap(), b"0x01,0xFE");
        assert_eq!(Value::Package(alloc::vec![]).to_integer(true), Err(ErrorKind::WrongType));
    }
}
