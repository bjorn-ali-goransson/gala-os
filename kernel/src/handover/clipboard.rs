//! Window stations' clipboards across a kernel handover (ROADMAP R9
//! "Next" 2; ARCHITECTURE "The clipboard across a handover"): the
//! record's format for each clipboard anyone used, by its station's
//! name. Plain data, host-tested; `carry` fills it (`Clipboard::carry`)
//! and gives it back (`Clipboard::adopt`). REQUIRED (a reader that
//! skipped it would give programs an empty clipboard and a sequence
//! number gone back to 0), written only when there is such a clipboard.
//!
//! ```text
//! CLIPBOARDS  an entry per clipboard:
//!   station   its session (u32), its name (wide), 0 or 1 and the
//!             owner's SID (68 bytes: a logon session's station, made
//!             for that user if the next kernel has not), as
//!             WINDOW_STATIONS names a station
//!   state     flags (u32; OPEN: a thread has it open, OWNED: it has an
//!             owner, MADE: the station is a program's, which
//!             WINDOW_STATIONS makes again), the sequence number, the sequence number at the
//!             last EmptyClipboard, the one at the opening (u32 each);
//!             the opener (pid u32, tid u32, window u64) and the owner
//!             (pid u32, 0 u32, window u64), zeros when none
//!   listeners table (LISTENER_STRIDE: pid u32, 0 u32, window u64)
//!   formats   their count (u32), then per format, in enumeration
//!             order: format, kind, setter's pid, serial, source format
//!             (a synthesized one's), flags (u32 each; DATA: bytes
//!             follow, CHARGED: charged to the setter's quota), the
//!             bytes (blob; empty without DATA)
//! ```
//!
//! There is no viewer chain (SetClipboardViewer is not modelled: ARCHITECTURE
//! "The clipboard"), so none is carried.

use super::record::{Reader, Writer};
use crate::mm::heap::{AllocError, KArc, TryVec};
use crate::nt::clipboard::{Carried, CarriedFormat, Opener};
use crate::nt::token::Sid;
use alloc::vec::Vec;

/// The state's flags.
pub const OPEN: u32 = 1;
pub const OWNED: u32 = 2;
pub const MADE: u32 = 4;
/// A format's flags.
pub const DATA: u32 = 1;
pub const CHARGED: u32 = 2;

const LISTENER_STRIDE: u32 = 16;

/// A clipboard and the station it is of.
pub struct Board {
    pub session: u32,
    pub station: Vec<u16>,
    /// A logon session's station's owner (`winsta::Named::owner`).
    pub owner: Option<Sid>,
    /// The station is a program's (not permanent).
    pub made: bool,
    pub clip: Carried,
}

pub fn write(w: &mut Writer, b: &Board) -> Result<(), AllocError> {
    let e = w.begin_entry()?;
    w.u32(b.session)?;
    w.wide(&b.station)?;
    match &b.owner {
        None => w.u32(0)?,
        Some(sid) => {
            w.u32(1)?;
            w.bytes(&sid.to_padded())?;
        }
    }
    let c = &b.clip;
    let flags = if c.open.is_some() { OPEN } else { 0 }
        | if c.owner.is_some() { OWNED } else { 0 }
        | if b.made { MADE } else { 0 };
    w.u32(flags)?;
    w.u32(c.sequence)?;
    w.u32(c.emptied)?;
    w.u32(c.open_sequence)?;
    let o = c.open.unwrap_or(Opener { pid: 0, tid: 0, hwnd: 0 });
    w.u32(o.pid)?;
    w.u32(o.tid)?;
    w.u64(o.hwnd)?;
    let (pid, hwnd) = c.owner.unwrap_or((0, 0));
    w.u32(pid)?;
    w.u32(0)?;
    w.u64(hwnd)?;
    w.table(c.listeners.len() as u32, LISTENER_STRIDE)?;
    for &(pid, hwnd) in &c.listeners {
        w.u32(pid)?;
        w.u32(0)?;
        w.u64(hwnd)?;
    }
    w.u32(c.formats.len() as u32)?;
    for f in &c.formats {
        w.u32(f.format)?;
        w.u32(f.kind)?;
        w.u32(f.pid)?;
        w.u32(f.serial)?;
        w.u32(f.from)?;
        let flags = if f.data.is_some() { DATA } else { 0 } | if f.charged { CHARGED } else { 0 };
        w.u32(flags)?;
        w.blob(f.data.as_ref().map_or(&[][..], |d| &d[..]))?;
    }
    w.end_entry(e)
}

pub fn read(e: &mut Reader<'_>) -> Result<Board, AllocError> {
    let session = e.u32();
    let station = e.wide().to_vec()?;
    let owner = match e.u32() {
        0 => None,
        _ => Sid::parse(&e.array::<68>()),
    };
    let flags = e.u32();
    let (sequence, emptied, open_sequence) = (e.u32(), e.u32(), e.u32());
    let opener = Opener { pid: e.u32(), tid: e.u32(), hwnd: e.u64() };
    let owned = (e.u32(), e.u32(), e.u64());
    let mut listeners = Vec::new();
    for mut l in e.table().iter() {
        let pid = l.u32();
        l.u32();
        listeners.try_push((pid, l.u64()))?;
    }
    let count = e.u32() as usize;
    let mut formats = Vec::new();
    // A count the entry cannot hold is damage: no more formats than
    // the clipboard holds.
    formats
        .try_reserve_exact(count.min(crate::nt::clipboard::MAX_FORMATS))
        .map_err(|_| AllocError)?;
    for _ in 0..count.min(crate::nt::clipboard::MAX_FORMATS) {
        let (format, kind, pid, serial, from, flags) =
            (e.u32(), e.u32(), e.u32(), e.u32(), e.u32(), e.u32());
        let bytes = e.blob();
        let data = if flags & DATA != 0 {
            let mut v = Vec::new();
            v.try_extend_from_slice(bytes)?;
            Some(KArc::try_new(v)?)
        } else {
            None
        };
        formats.try_push(CarriedFormat {
            format,
            kind,
            data,
            pid,
            serial,
            from,
            charged: flags & CHARGED != 0,
        })?;
    }
    Ok(Board {
        session,
        station,
        owner,
        made: flags & MADE != 0,
        clip: Carried {
            open: (flags & OPEN != 0).then_some(opener),
            open_sequence,
            owner: (flags & OWNED != 0).then_some((owned.0, owned.2)),
            formats,
            sequence,
            emptied,
            listeners,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handover::record::{self, REQUIRED, tag};
    use crate::nt::clipboard::{
        CF_LOCALE, CF_TEXT, CF_UNICODETEXT, Clipboard, KIND_DELAYED, KIND_HANDLE, KIND_MEMORY,
    };

    fn arc(b: &[u8]) -> Option<KArc<Vec<u8>>> {
        Some(KArc::try_new(b.to_vec()).unwrap())
    }

    /// A clipboard as a program leaves it: opened, emptied and set by pid
    /// 12's window, closed (CF_LOCALE and the text formats added), a
    /// listener, then opened again by another thread.
    fn used() -> Clipboard {
        let c = Clipboard::new();
        c.open(12, 40, 0x1_0020).unwrap();
        c.empty(12, 40).unwrap();
        c.set(12, 40, CF_UNICODETEXT, KIND_MEMORY, arc(b"g\0a\0\0\0"), None).unwrap();
        c.set(12, 40, 0xc0a1, KIND_MEMORY, arc(&[1, 2, 3, 4, 5]), None).unwrap();
        c.set(12, 40, 2, KIND_HANDLE, arc(&7u64.to_le_bytes()), None).unwrap();
        c.set(12, 40, 0xc0a2, KIND_DELAYED, None, None).unwrap();
        c.close(12, 40, 0x409).unwrap();
        c.add_listener(12, 0x1_0020).unwrap();
        c.open(20, 44, 0).unwrap();
        c
    }

    fn formats(c: &Clipboard) -> Vec<u32> {
        let mut out = [0u32; 16];
        let n = c.formats(&mut out);
        out[..n].to_vec()
    }

    fn round_trip(b: &Board) -> Board {
        let mut wr = record::Writer::new(1).unwrap();
        wr.section(tag::CLIPBOARDS, 1, REQUIRED).unwrap();
        write(&mut wr, b).unwrap();
        let bytes = wr.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        let mut r = rec.section(tag::CLIPBOARDS).unwrap();
        let mut e = r.entry().unwrap();
        let back = read(&mut e).unwrap();
        assert!(r.entry().is_none());
        back
    }

    /// Carried and adopted, a clipboard is the same to every caller: its
    /// formats in order with their bytes and serials, the synthesized
    /// ones still made from their source, its sequence numbers, opener,
    /// owner and listener.
    #[test]
    fn a_clipboard_comes_back_the_same() {
        let c = used();
        let before = c.info(20, 44);
        let board = Board {
            session: 1,
            station: "WinSta0".encode_utf16().collect(),
            owner: None,
            made: false,
            clip: c.carry().unwrap().unwrap(),
        };
        let back = round_trip(&board);
        assert_eq!(
            (back.session, &back.station, back.owner, back.made),
            (1, &board.station, None, false)
        );
        let next = Clipboard::new();
        assert_eq!(next.adopt(back.clip, |_, _| None).unwrap(), 0);
        assert_eq!(next.info(20, 44), before);
        assert_eq!(formats(&next), formats(&c));
        assert_eq!(
            formats(&next)[..],
            [CF_UNICODETEXT, 0xc0a1, 2, 0xc0a2, CF_LOCALE, CF_TEXT, 7][..]
        );
        for f in formats(&c) {
            let (a, b) = (c.get(20, 44, f).unwrap(), next.get(20, 44, f).unwrap());
            assert_eq!((a.source, a.kind, a.serial, a.pid), (b.source, b.kind, b.serial, b.pid));
            assert_eq!(a.data.as_deref(), b.data.as_deref());
        }
        assert_eq!(next.get(20, 44, CF_TEXT).unwrap().source, CF_UNICODETEXT);
        // The listener is told of the next change, the opener may close.
        let closed = next.close(20, 44, 0x409).unwrap();
        assert!(!closed.changed);
        next.open(20, 44, 0).unwrap();
        next.empty(20, 44).unwrap();
        let closed = next.close(20, 44, 0x409).unwrap();
        assert_eq!(closed.notify.iter().copied().collect::<Vec<_>>(), [(12, 0x1_0020)]);
        assert_eq!(next.info(20, 44).sequence, before.sequence + 1);
    }

    /// A logon session's station is named with its owner; a format the
    /// setter's quota paid for is charged again, and says so when it
    /// cannot be.
    #[test]
    fn owner_and_charges() {
        let c = Clipboard::new();
        c.open(12, 40, 0).unwrap();
        c.empty(12, 40).unwrap();
        let block = crate::quota::Block::with_limits(12, "t", 1 << 20, 1 << 20, 100).unwrap();
        let held = crate::nt::clipboard::charge(&block, 3).unwrap();
        c.set(12, 40, 0xc0a1, KIND_MEMORY, arc(b"abc"), Some(held)).unwrap();
        c.close(12, 40, 0x409).unwrap();
        let carried = c.carry().unwrap().unwrap();
        assert!(carried.formats[0].charged);
        assert_eq!(carried.bytes(), 3);
        let sid = crate::nt::token::LOCAL_SYSTEM;
        let board = Board {
            session: 0,
            station: "Service-0x0-3e7$".encode_utf16().collect(),
            owner: Some(sid),
            made: true,
            clip: carried,
        };
        let back = round_trip(&board);
        assert_eq!((back.owner, back.made), (Some(sid), true));
        let mut asked = Vec::new();
        let next = Clipboard::new();
        let uncharged = next
            .adopt(back.clip, |pid, bytes| {
                asked.push((pid, bytes));
                None
            })
            .unwrap();
        assert_eq!((uncharged, asked), (1, alloc::vec![(12, 3)]));
        assert_eq!(
            next.get(12, 40, 0xc0a1).err(),
            Some(crate::nt::status::NtStatus::INVALID_LOCK_SEQUENCE)
        );
        next.open(12, 40, 0).unwrap();
        assert_eq!(
            next.get(12, 40, 0xc0a1).unwrap().data.as_deref().map(|d| &d[..]),
            Some(&b"abc"[..])
        );
    }

    /// A clipboard nobody used is not carried; one emptied to nothing
    /// is (its sequence number counts).
    #[test]
    fn an_unused_clipboard_is_not_carried() {
        let c = Clipboard::new();
        assert!(c.carry().unwrap().is_none());
        c.open(12, 40, 0).unwrap();
        c.empty(12, 40).unwrap();
        c.close(12, 40, 0x409).unwrap();
        c.process_ended(12);
        let carried = c.carry().unwrap().unwrap();
        assert!(carried.formats.is_empty() && carried.owner.is_none());
        assert_eq!(carried.sequence, 1);
    }
}
