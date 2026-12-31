//! Device identification (ACPI 6.5, 6.1.5 _HID, 6.1.2 _CID): an id is
//! either an EISA id as an integer (EISAID("PNP0A03") is 0x030ad041:
//! three letters of five bits each and four hexadecimal digits, the two
//! 16-bit halves big-endian) or a string ("ACPI0003", "PNP0C0A").

use crate::error::ErrorKind;
use crate::interp::Interpreter;
use crate::namespace::NodeId;
use crate::platform::Platform;
use crate::value::Value;

/// The integer EISAID() makes of a seven-character id.
pub const fn eisa_id(id: &[u8; 7]) -> u32 {
    const fn hex(c: u8) -> u32 {
        (match c {
            b'0'..=b'9' => c - b'0',
            b'A'..=b'F' => c - b'A' + 10,
            b'a'..=b'f' => c - b'a' + 10,
            _ => 0,
        }) as u32
    }
    let vendor = ((id[0] as u32 - 0x40) & 0x1f) << 10
        | ((id[1] as u32 - 0x40) & 0x1f) << 5
        | ((id[2] as u32 - 0x40) & 0x1f);
    let product = hex(id[3]) << 12 | hex(id[4]) << 8 | hex(id[5]) << 4 | hex(id[6]);
    u32::from_le_bytes([(vendor >> 8) as u8, vendor as u8, (product >> 8) as u8, product as u8])
}

/// An EISA id's seven characters.
pub fn eisa_text(v: u32) -> [u8; 7] {
    let b = v.to_le_bytes();
    let vendor = u32::from(b[0]) << 8 | u32::from(b[1]);
    let product = u32::from(b[2]) << 8 | u32::from(b[3]);
    let hex = |n: u32| -> u8 {
        let n = (n & 0xf) as u8;
        if n < 10 { b'0' + n } else { b'A' + n - 10 }
    };
    [
        ((vendor >> 10) & 0x1f) as u8 + 0x40,
        ((vendor >> 5) & 0x1f) as u8 + 0x40,
        (vendor & 0x1f) as u8 + 0x40,
        hex(product >> 12),
        hex(product >> 8),
        hex(product >> 4),
        hex(product),
    ]
}

/// Whether `v` (an _HID or one _CID) is `id`.
pub fn is(v: &Value, id: &[u8]) -> bool {
    match v {
        Value::Integer(i) => id.len() == 7 && eisa_text(*i as u32) == id[..7],
        Value::String(s) => s.as_slice() == id,
        _ => false,
    }
}

/// Whether the device's _HID or any of its _CIDs is `id`.
pub fn has_id<P: Platform>(
    it: &mut Interpreter<P>,
    node: NodeId,
    id: &[u8],
) -> Result<bool, ErrorKind> {
    if let Some(v) = it.child_value(node, *b"_HID")?
        && is(&v, id)
    {
        return Ok(true);
    }
    Ok(match it.child_value(node, *b"_CID")? {
        Some(Value::Package(p)) => p.iter().any(|v| is(v, id)),
        Some(v) => is(&v, id),
        None => false,
    })
}

/// A PCI or PCI Express host bridge (PNP0A03, PNP0A08).
pub fn is_host_bridge<P: Platform>(
    it: &mut Interpreter<P>,
    node: NodeId,
) -> Result<bool, ErrorKind> {
    Ok(has_id(it, node, b"PNP0A08")? || has_id(it, node, b"PNP0A03")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eisa_ids() {
        assert_eq!(eisa_id(b"PNP0A03"), 0x030a_d041);
        assert_eq!(&eisa_text(0x030a_d041), b"PNP0A03");
        assert_eq!(&eisa_text(eisa_id(b"PNP0C0A")), b"PNP0C0A");
        assert!(is(&Value::Integer(u64::from(eisa_id(b"PNP0C0D"))), b"PNP0C0D"));
        assert!(is(&Value::String(b"ACPI0003".to_vec()), b"ACPI0003"));
    }
}
