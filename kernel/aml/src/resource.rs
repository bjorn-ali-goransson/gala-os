//! Resource templates (ACPI 6.5, 6.4 "Resource Data Types for ACPI"): the
//! buffers _CRS, _PRS and _SRS carry. Small items are a tag byte (bit 7
//! clear; the type in bits 6-3, the length in bits 2-0) and that many
//! bytes; large items a tag byte (bit 7 set; the type in bits 6-0) and a
//! 16-bit length. What gala reads of them: interrupts, the IRQ
//! descriptor (small type 4, 6.4.2.1) and the Extended Interrupt
//! descriptor (large type 9, 6.4.3.6).

use crate::error::ErrorKind;
use crate::mem::{MemResult, TryPush};
use alloc::vec::Vec;

pub const SMALL_IRQ: u8 = 0x04;
pub const SMALL_IO: u8 = 0x08;
pub const SMALL_FIXED_IO: u8 = 0x09;
pub const SMALL_END: u8 = 0x0f;
pub const LARGE_EXTENDED_IRQ: u8 = 0x09;

/// The most interrupts one descriptor keeps here.
pub const MAX_IRQS: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Interrupts {
    pub irqs: [u32; MAX_IRQS],
    pub count: usize,
    /// Edge-triggered (else level).
    pub edge: bool,
    pub active_low: bool,
    pub shared: bool,
    /// From an Extended Interrupt descriptor (else an IRQ one).
    pub extended: bool,
}

impl Interrupts {
    pub fn list(&self) -> &[u32] {
        &self.irqs[..self.count]
    }

    fn push(&mut self, irq: u32) {
        if self.count < MAX_IRQS {
            self.irqs[self.count] = irq;
            self.count += 1;
        }
    }
}

/// Each item's type (small: 0-15, large: 0x80 | type) and its data.
pub fn items(buf: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut at = 0;
    core::iter::from_fn(move || {
        let tag = *buf.get(at)?;
        let (kind, start, len) = if tag & 0x80 == 0 {
            ((tag >> 3) & 0x0f, at + 1, usize::from(tag & 7))
        } else {
            let len = u16::from_le_bytes([*buf.get(at + 1)?, *buf.get(at + 2)?]);
            (0x80 | (tag & 0x7f), at + 3, usize::from(len))
        };
        let data = buf.get(start..start + len)?;
        at = start + len;
        (kind != SMALL_END).then_some((kind, data))
    })
}

/// The template's first interrupt descriptor.
pub fn first_interrupts(buf: &[u8]) -> Option<Interrupts> {
    all_interrupts(buf).next()
}

/// Every interrupt descriptor of the template, in its order (a Generic
/// Event Device's `_CRS` has one per event interrupt, or one with many).
pub fn all_interrupts(buf: &[u8]) -> impl Iterator<Item = Interrupts> + '_ {
    items(buf).filter_map(|(kind, data)| interrupts(kind, data))
}

fn interrupts(kind: u8, data: &[u8]) -> Option<Interrupts> {
    let mut out = Interrupts::default();
    match kind {
        SMALL_IRQ if data.len() >= 2 => {
            let mask = u16::from_le_bytes([data[0], data[1]]);
            for i in 0..16 {
                if mask & (1 << i) != 0 {
                    out.push(i);
                }
            }
            // Without the information byte: edge, active high.
            let info = data.get(2).copied().unwrap_or(0x01);
            out.edge = info & 0x01 != 0;
            out.active_low = info & 0x08 != 0;
            out.shared = info & 0x10 != 0;
            Some(out)
        }
        k if k == 0x80 | LARGE_EXTENDED_IRQ && data.len() >= 2 => {
            let flags = data[0];
            let n = usize::from(data[1]);
            for i in 0..n {
                let at = 2 + 4 * i;
                let Some(b) = data.get(at..at + 4) else { break };
                out.push(u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            }
            out.edge = flags & 0x02 != 0;
            out.active_low = flags & 0x04 != 0;
            out.shared = flags & 0x08 != 0;
            out.extended = true;
            Some(out)
        }
        _ => None,
    }
}

/// The I/O ports of the template, in its order: each I/O Port
/// descriptor's minimum base (6.4.2.5: a device's fixed ports have their
/// minimum and maximum equal) and each Fixed Location I/O descriptor's
/// base (6.4.2.6), with their lengths. An embedded controller's `_CRS`
/// is its data port, then its command/status port (12.11).
pub fn io_ports(buf: &[u8]) -> impl Iterator<Item = (u16, u8)> + '_ {
    items(buf).filter_map(|(kind, data)| match kind {
        SMALL_IO if data.len() >= 7 => Some((u16::from_le_bytes([data[1], data[2]]), data[6])),
        SMALL_FIXED_IO if data.len() >= 3 => {
            Some((u16::from_le_bytes([data[0], data[1]]) & 0x3ff, data[2]))
        }
        _ => None,
    })
}

/// The template _SRS is given to choose `irq` of the possible ones `like`
/// describes (a descriptor of the same kind and flags, then the end tag
/// with checksum 0, "the checksum is ignored").
pub fn choose(like: &Interrupts, irq: u32) -> Result<Vec<u8>, ErrorKind> {
    let mut b = Vec::new();
    let put = |b: &mut Vec<u8>, bytes: &[u8]| -> MemResult<()> {
        for &x in bytes {
            b.try_push(x)?;
        }
        Ok(())
    };
    if like.extended {
        let flags = 0x01
            | if like.edge { 0x02 } else { 0 }
            | if like.active_low { 0x04 } else { 0 }
            | if like.shared { 0x08 } else { 0 };
        put(&mut b, &[0x89, 6, 0, flags, 1])?;
        put(&mut b, &irq.to_le_bytes())?;
    } else {
        if irq >= 16 {
            return Err(ErrorKind::WrongType);
        }
        let mask = 1u16 << irq;
        let info = if like.edge { 0x01 } else { 0 }
            | if like.active_low { 0x08 } else { 0 }
            | if like.shared { 0x10 } else { 0 };
        put(&mut b, &[0x23, mask as u8, (mask >> 8) as u8, info])?;
    }
    put(&mut b, &[0x79, 0])?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupt_descriptors() {
        // IRQ (Level, ActiveHigh, Shared) {5, 10, 11}
        let irq = [0x23, 0x20, 0x0c, 0x10, 0x79, 0x00];
        let i = first_interrupts(&irq).unwrap();
        assert_eq!(i.list(), &[5, 10, 11]);
        assert!(!i.edge && !i.active_low && i.shared && !i.extended);
        // Interrupt (ResourceConsumer, Level, ActiveHigh, Shared) {16, 17}
        let ext = [0x89, 10, 0, 0x09, 2, 16, 0, 0, 0, 17, 0, 0, 0, 0x79, 0];
        let e = first_interrupts(&ext).unwrap();
        assert_eq!(e.list(), &[16, 17]);
        assert!(!e.edge && e.shared && e.extended);
        let srs = choose(&e, 17).unwrap();
        assert_eq!(first_interrupts(&srs).unwrap().list(), &[17]);
        let srs = choose(&i, 10).unwrap();
        assert_eq!(first_interrupts(&srs).unwrap().list(), &[10]);
        assert_eq!(first_interrupts(&[0x79, 0]), None);
        assert_eq!(first_interrupts(&[0x89, 0xff]), None);
        // Two descriptors, an IRQ and an Extended Interrupt, both read.
        let two = [0x23, 0x20, 0x00, 0x01, 0x89, 6, 0, 0x03, 1, 41, 0, 0, 0, 0x79, 0];
        let all: Vec<Interrupts> = all_interrupts(&two).collect();
        assert_eq!(all.len(), 2);
        assert_eq!((all[0].list(), all[0].edge), (&[5][..], true));
        assert_eq!((all[1].list(), all[1].edge, all[1].extended), (&[41][..], true, true));
        // IO (Decode16, 0x62, 0x62, 0, 1), FixedIO (0x66, 1).
        let io = [0x47, 0x01, 0x62, 0x00, 0x62, 0x00, 0x00, 0x01, 0x4b, 0x66, 0x00, 0x01, 0x79, 0];
        assert_eq!(io_ports(&io).collect::<Vec<_>>(), [(0x62, 1), (0x66, 1)]);
        assert_eq!(io_ports(&two).count(), 0);
    }
}
