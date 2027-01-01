//! The screen across a kernel handover on virtio-gpu (ROADMAP R9 "Next"
//! 2; ARCHITECTURE "Desktops across a handover"): the record's format for
//! a virtio-gpu the previous kernel left running, showing its last
//! picture, instead of resetting it with the other devices. Plain data,
//! host-tested; `display` fills it (`keep_for_handover`) and takes the
//! device over from it (`display::init`), `mm::init` keeps its memory out
//! of the allocator until then.
//!
//! ```text
//! SCANOUT (REQUIRED, written only when the device is left running):
//!   entry: PCI bus, device, function u32s; the scanout u32; width u32,
//!          height u32; the screen's bytes u64
//!   then an entry per range of memory the device was given:
//!          what u32 (SCREEN: the screen resource's backing, in order;
//!          DEVICE: its queues' rings and slots, the cursor's backing),
//!          physical address u64, bytes u64
//! ```
//!
//! The next kernel resets the device (the screen is dark from then),
//! makes the screen's resource again on the same memory and shows it
//! (the previous kernel's last picture, no redraw), and only then frees
//! the DEVICE ranges: the device may use every range until it is reset.
//! REQUIRED: a kernel that did not claim the ranges at boot would hand
//! memory the device still reads to others.

use super::record::{Reader, Writer};
use crate::mm::heap::{AllocError, TryVec};
use alloc::vec::Vec;

/// The screen resource's backing (adopted as the new screen memory).
pub const SCREEN: u32 = 1;
/// Other memory the device was given (freed once it is reset).
pub const DEVICE: u32 = 2;

/// A range of memory the running device was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub what: u32,
    pub base: u64,
    pub len: u64,
}

/// The device left running and what it shows.
#[derive(Debug, PartialEq, Eq)]
pub struct Kept {
    /// PCI bus, device, function.
    pub at: (u8, u8, u8),
    pub scanout: u32,
    pub size: (u32, u32),
    /// Bytes of the screen's memory in use (width * height * 4).
    pub screen_bytes: u64,
    pub ranges: Vec<Range>,
}

impl Kept {
    /// The SCREEN ranges, in order.
    pub fn screen(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.ranges.iter().filter(|r| r.what == SCREEN).map(|r| (r.base, r.len))
    }

    /// The DEVICE ranges.
    pub fn device(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.ranges.iter().filter(|r| r.what == DEVICE).map(|r| (r.base, r.len))
    }

    /// Bytes of every range.
    pub fn bytes(&self) -> u64 {
        self.ranges.iter().map(|r| r.len).sum()
    }
}

pub fn write(w: &mut Writer, k: &Kept) -> Result<(), AllocError> {
    let e = w.begin_entry()?;
    w.u32(k.at.0.into())?;
    w.u32(k.at.1.into())?;
    w.u32(k.at.2.into())?;
    w.u32(k.scanout)?;
    w.u32(k.size.0)?;
    w.u32(k.size.1)?;
    w.u64(k.screen_bytes)?;
    w.end_entry(e)?;
    for r in &k.ranges {
        let e = w.begin_entry()?;
        w.u32(r.what)?;
        w.u64(r.base)?;
        w.u64(r.len)?;
        w.end_entry(e)?;
    }
    Ok(())
}

/// The ranges alone, without allocating (`mm::init`, before the heap).
pub fn ranges<'a>(mut r: Reader<'a>) -> impl Iterator<Item = Range> + 'a {
    let _head = r.entry();
    after_head(r)
}

/// The range entries that follow the head, already read from `r`.
fn after_head<'a>(mut r: Reader<'a>) -> impl Iterator<Item = Range> + 'a {
    core::iter::from_fn(move || {
        let mut e = r.entry()?;
        Some(Range { what: e.u32(), base: e.u64(), len: e.u64() })
    })
}

pub fn read(mut r: Reader<'_>) -> Result<Option<Kept>, AllocError> {
    let Some(mut head) = r.entry() else { return Ok(None) };
    let byte = |v: u32| u8::try_from(v).unwrap_or(u8::MAX);
    let at = (byte(head.u32()), byte(head.u32()), byte(head.u32()));
    let scanout = head.u32();
    let size = (head.u32(), head.u32());
    let screen_bytes = head.u64();
    let mut ranges = Vec::new();
    for range in after_head(r) {
        ranges.try_push(range)?;
    }
    Ok(Some(Kept { at, scanout, size, screen_bytes, ranges }))
}

#[cfg(test)]
mod tests {
    use super::super::record::{self, REQUIRED, Writer, tag};
    use super::*;

    fn sample() -> Kept {
        let ranges = vec![
            Range { what: SCREEN, base: 0x20_0000, len: 0x10_0000 },
            Range { what: SCREEN, base: 0x40_0000, len: 0x3_0000 },
            Range { what: DEVICE, base: 0x5000, len: 0x2000 },
        ];
        Kept { at: (0, 3, 0), scanout: 0, size: (640, 480), screen_bytes: 640 * 480 * 4, ranges }
    }

    fn encoded(k: &Kept) -> Vec<u8> {
        let mut w = Writer::new(1).unwrap();
        w.section(tag::SCANOUT, 1, REQUIRED).unwrap();
        write(&mut w, k).unwrap();
        w.finish().unwrap()
    }

    #[test]
    fn round_trip() {
        let k = sample();
        let bytes = encoded(&k);
        let rec = record::parse(&bytes).unwrap();
        let back = read(rec.section(tag::SCANOUT).unwrap()).unwrap().unwrap();
        assert_eq!(back, k);
        assert_eq!(
            back.screen().collect::<Vec<_>>(),
            [(0x20_0000, 0x10_0000), (0x40_0000, 0x3_0000)]
        );
        assert_eq!(back.device().collect::<Vec<_>>(), [(0x5000, 0x2000)]);
        assert_eq!(back.bytes(), 0x10_0000 + 0x3_0000 + 0x2000);
        // mm::init's view: the same ranges, without the heap.
        let rs: Vec<Range> = ranges(rec.section(tag::SCANOUT).unwrap()).collect();
        assert_eq!(rs, k.ranges);
    }

    #[test]
    fn empty_and_short_sections() {
        let mut w = Writer::new(1).unwrap();
        w.section(tag::SCANOUT, 1, REQUIRED).unwrap();
        let bytes = w.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        assert_eq!(read(rec.section(tag::SCANOUT).unwrap()).unwrap(), None);
        assert_eq!(ranges(rec.section(tag::SCANOUT).unwrap()).count(), 0);
        // A head cut short: the rest reads as 0 (no screen, nothing shown
        // from it: `display::init` refuses a size of 0).
        let mut w = Writer::new(1).unwrap();
        w.section(tag::SCANOUT, 1, REQUIRED).unwrap();
        let e = w.begin_entry().unwrap();
        w.u32(1).unwrap();
        w.end_entry(e).unwrap();
        let bytes = w.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        let k = read(rec.section(tag::SCANOUT).unwrap()).unwrap().unwrap();
        assert_eq!((k.at, k.size, k.screen_bytes, k.ranges.len()), ((1, 0, 0), (0, 0), 0, 0));
    }
}
