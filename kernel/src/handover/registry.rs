//! The registry across a kernel handover (ROADMAP R9 "Next" 1 and 2;
//! ARCHITECTURE "Registry keys across a handover"): the record's formats
//! for what the next kernel's boot would not make again of the registry,
//! and for the key objects programs hold with their change notifications.
//! Plain data, host-tested; `carry` fills them and gives them back.
//! Both REQUIRED (a reader that skipped them would give programs a
//! registry without their keys, or handles to nothing), written only
//! when there is such state.
//!
//! ```text
//! REGISTRY       a header entry: flags (u32; WHOLE: no change log keeps
//!                the keys made or changed since boot, so they are here;
//!                else only the volatile keys), the change count (u32);
//!                then an entry per change, in order: flags (u32;
//!                VOLATILE: its key is volatile), the change as the
//!                registry's change log writes one (blob: nt::reglog's
//!                record, CRC and all)
//! REGISTRY_KEYS  an entry per key object: its object id (u32), flags
//!                (u32; DELETED: deleted while open, WATCHED: a watch
//!                follows), its key's full name (wide; empty when
//!                deleted), the name it was opened by (wide); with
//!                WATCHED: the watch's pid (u64), its subordinate key
//!                object's id (u32, 0: none), filter (u32), subtree
//!                (u32), a change kept (u32), table of waiting requests
//!                (REQUEST_STRIDE: pid u64, IO_STATUS_BLOCK u64, event id
//!                u32, the completion routine's thread id u32 (0: none),
//!                routine u64, its three arguments u64, the thread it
//!                ends with u64 (0: thread-agnostic))
//! ```

use super::record::{Reader, Writer};
use crate::mm::heap::{AllocError, TryVec};
use crate::nt::reglog::RegOp;
use crate::nt::regnotify::{Carried as Watch, CarriedRequest};
use alloc::vec::Vec;

/// REGISTRY's header flag: the keys made or changed since boot are in the
/// section (no change log keeps them).
pub const WHOLE: u32 = 1;
/// A change's flag: its key is volatile.
pub const VOLATILE: u32 = 1;
/// A key object's flags.
pub const DELETED: u32 = 1;
pub const WATCHED: u32 = 2;

const REQUEST_STRIDE: u32 = 64;

/// What the next kernel applies to its registry after its boot's keys
/// (and the disk's log).
#[derive(Debug, PartialEq, Eq)]
pub struct Changes {
    /// The keys made or changed since boot are among the changes (no
    /// change log keeps them); else only the volatile keys are.
    pub whole: bool,
    /// Each change and whether its key is volatile.
    pub ops: Vec<(RegOp, bool)>,
}

/// A key object a program holds, objects named by ids.
#[derive(Debug, PartialEq, Eq)]
pub struct Key {
    pub object: u32,
    /// Deleted while open: its handles read STATUS_KEY_DELETED.
    pub deleted: bool,
    /// Its key's full name (`\REGISTRY\...`), empty when deleted.
    pub path: Vec<u16>,
    /// The name it was opened by (KeyNameInformation), empty: the stored.
    pub opened_as: Vec<u16>,
    pub watch: Option<Watch<u32>>,
}

/// The counts a log line gives: (keys, values, volatile keys, boot keys
/// deleted).
pub fn counts(c: &Changes) -> (usize, usize, usize, usize) {
    let (mut keys, mut values, mut volatile, mut gone) = (0, 0, 0, 0);
    for (op, v) in &c.ops {
        match op {
            RegOp::CreateKey { .. } => {
                keys += 1;
                volatile += usize::from(*v);
            }
            RegOp::SetValue { .. } => values += 1,
            RegOp::DeleteKey { .. } => gone += 1,
            _ => {}
        }
    }
    (keys, values, volatile, gone)
}

pub fn write_changes(w: &mut Writer, c: &Changes) -> Result<(), AllocError> {
    let e = w.begin_entry()?;
    w.u32(if c.whole { WHOLE } else { 0 })?;
    w.u32(c.ops.len() as u32)?;
    w.end_entry(e)?;
    let mut bytes = Vec::new();
    for (op, volatile) in &c.ops {
        bytes.clear();
        op.encode(&mut bytes).map_err(|_| AllocError)?;
        let e = w.begin_entry()?;
        w.u32(if *volatile { VOLATILE } else { 0 })?;
        w.blob(&bytes)?;
        w.end_entry(e)?;
    }
    Ok(())
}

/// Err(None): out of memory; Err(Some(i)): change `i` does not decode.
pub fn read_changes(mut r: Reader<'_>) -> Result<Changes, Option<usize>> {
    let whole = r.entry().is_some_and(|mut h| h.u32() & WHOLE != 0);
    let mut ops = Vec::new();
    let mut i = 0;
    while let Some(mut e) = r.entry() {
        let volatile = e.u32() & VOLATILE != 0;
        let (mut decoded, used) = crate::nt::reglog::decode_all(e.blob()).map_err(|_| None)?;
        if decoded.len() != 1 || used == 0 {
            return Err(Some(i));
        }
        let op = decoded.pop().ok_or(Some(i))?;
        ops.try_push((op, volatile)).map_err(|_| None)?;
        i += 1;
    }
    Ok(Changes { whole, ops })
}

pub fn write_key(w: &mut Writer, k: &Key) -> Result<(), AllocError> {
    let e = w.begin_entry()?;
    w.u32(k.object)?;
    let flags = if k.deleted { DELETED } else { 0 } | if k.watch.is_some() { WATCHED } else { 0 };
    w.u32(flags)?;
    w.wide(&k.path)?;
    w.wide(&k.opened_as)?;
    if let Some(watch) = &k.watch {
        w.u64(watch.pid)?;
        w.u32(watch.subordinate.unwrap_or(0))?;
        w.u32(watch.filter)?;
        w.u32(u32::from(watch.tree))?;
        w.u32(u32::from(watch.changed))?;
        w.table(watch.requests.len() as u32, REQUEST_STRIDE)?;
        for r in &watch.requests {
            w.u64(r.pid)?;
            w.u64(r.iosb)?;
            w.u32(r.event.unwrap_or(0))?;
            let (thread, routine, args) = r.apc.unwrap_or((0, 0, [0; 3]));
            w.u32(thread)?;
            w.u64(routine)?;
            for a in args {
                w.u64(a)?;
            }
            w.u64(r.thread.unwrap_or(0))?;
        }
    }
    w.end_entry(e)
}

pub fn read_key(e: &mut Reader<'_>) -> Result<Key, AllocError> {
    let object = e.u32();
    let flags = e.u32();
    let path = e.wide().to_vec()?;
    let opened_as = e.wide().to_vec()?;
    let watch = if flags & WATCHED != 0 {
        let pid = e.u64();
        let subordinate = Some(e.u32()).filter(|&o| o != 0);
        let (filter, tree, changed) = (e.u32(), e.u32() != 0, e.u32() != 0);
        let mut requests = Vec::new();
        for mut r in e.table().iter() {
            let (pid, iosb) = (r.u64(), r.u64());
            let event = Some(r.u32()).filter(|&o| o != 0);
            let thread = r.u32();
            let routine = r.u64();
            let args = [r.u64(), r.u64(), r.u64()];
            let apc = (thread != 0).then_some((thread, routine, args));
            let ends_with = Some(r.u64()).filter(|&t| t != 0);
            requests.try_push(CarriedRequest { pid, iosb, event, apc, thread: ends_with })?;
        }
        Some(Watch { pid, subordinate, filter, tree, changed, requests })
    } else {
        None
    };
    Ok(Key { object, deleted: flags & DELETED != 0, path, opened_as, watch })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handover::record::{self, REQUIRED, tag};

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn changes() -> Changes {
        Changes {
            whole: true,
            ops: alloc::vec![
                (RegOp::DeleteKey { key: w("\\REGISTRY\\MACHINE\\SOFTWARE\\Gone") }, false),
                (
                    RegOp::CreateKey {
                        key: w("\\REGISTRY\\MACHINE\\SOFTWARE\\GalaHandover"),
                        class: w("cls"),
                        last_write: 0x01db_0000_0000_0001,
                        reset: true,
                    },
                    false,
                ),
                (
                    RegOp::SetValue {
                        key: w("\\REGISTRY\\MACHINE\\SOFTWARE\\GalaHandover"),
                        name: w("Kept"),
                        kind: 1,
                        data: b"b\0e\0\0\0".to_vec(),
                    },
                    false,
                ),
                (
                    RegOp::CreateKey {
                        key: w("\\REGISTRY\\MACHINE\\SOFTWARE\\GalaHandover\\Volatile"),
                        class: Vec::new(),
                        last_write: 7,
                        reset: true,
                    },
                    true,
                ),
                (
                    RegOp::SetSecurity {
                        key: w("\\REGISTRY\\MACHINE\\SOFTWARE\\GalaHandover\\Volatile"),
                        descriptor: alloc::vec![1, 0, 4, 0x80, 0, 0, 0, 0],
                    },
                    true,
                ),
            ],
        }
    }

    fn keys() -> Vec<Key> {
        alloc::vec![
            Key {
                object: 4,
                deleted: false,
                path: w("\\REGISTRY\\MACHINE\\SOFTWARE\\GalaHandover"),
                opened_as: w("\\Registry\\Machine\\SOFTWARE\\GalaHandover"),
                watch: Some(Watch {
                    pid: 12,
                    subordinate: Some(9),
                    filter: 4,
                    tree: true,
                    changed: false,
                    requests: alloc::vec![
                        CarriedRequest {
                            pid: 12,
                            iosb: 0x1400_0010,
                            event: Some(5),
                            apc: None,
                            thread: Some(36),
                        },
                        CarriedRequest {
                            pid: 12,
                            iosb: 0,
                            event: None,
                            apc: Some((3, 0x1400_2000, [1, 2, 3])),
                            thread: None,
                        },
                    ],
                }),
            },
            Key { object: 6, deleted: true, path: Vec::new(), opened_as: Vec::new(), watch: None },
            Key {
                object: 9,
                deleted: false,
                path: w("\\REGISTRY\\USER\\S-1-5-18"),
                opened_as: Vec::new(),
                watch: Some(Watch {
                    pid: 12,
                    subordinate: None,
                    filter: 1,
                    tree: false,
                    changed: true,
                    requests: Vec::new(),
                }),
            },
        ]
    }

    fn written() -> Vec<u8> {
        let mut wr = record::Writer::new(1).unwrap();
        wr.section(tag::REGISTRY, 1, REQUIRED).unwrap();
        write_changes(&mut wr, &changes()).unwrap();
        wr.section(tag::REGISTRY_KEYS, 1, REQUIRED).unwrap();
        for k in &keys() {
            write_key(&mut wr, k).unwrap();
        }
        wr.finish().unwrap()
    }

    #[test]
    fn changes_and_keys_round_trip() {
        let bytes = written();
        let rec = record::parse(&bytes).unwrap();
        assert_eq!(read_changes(rec.section(tag::REGISTRY).unwrap()).unwrap(), changes());
        let mut r = rec.section(tag::REGISTRY_KEYS).unwrap();
        let mut got = Vec::new();
        while let Some(mut e) = r.entry() {
            got.push(read_key(&mut e).unwrap());
        }
        assert_eq!(got, keys());
        assert_eq!(counts(&changes()), (2, 1, 1, 1));
    }

    #[test]
    fn only_volatile_keys_without_the_whole_flag() {
        let mut wr = record::Writer::new(1).unwrap();
        wr.section(tag::REGISTRY, 1, REQUIRED).unwrap();
        let c = Changes { whole: false, ops: changes().ops.into_iter().filter(|o| o.1).collect() };
        write_changes(&mut wr, &c).unwrap();
        let bytes = wr.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        let back = read_changes(rec.section(tag::REGISTRY).unwrap()).unwrap();
        assert!(!back.whole);
        assert_eq!(back, c);
    }

    #[test]
    fn a_damaged_change_names_its_index() {
        // A change whose log record does not check out: the reader says
        // which (the record's own CRC passes: the damage is inside the
        // change's blob, as a writer bug would leave it).
        let mut wr = record::Writer::new(1).unwrap();
        wr.section(tag::REGISTRY, 1, REQUIRED).unwrap();
        let e = wr.begin_entry().unwrap();
        wr.u32(WHOLE).unwrap();
        wr.u32(2).unwrap();
        wr.end_entry(e).unwrap();
        let mut good = Vec::new();
        RegOp::DeleteKey { key: w("\\REGISTRY\\MACHINE\\X") }.encode(&mut good).unwrap();
        for blob in [&good[..], &b"GREGnotarecord!!"[..]] {
            let e = wr.begin_entry().unwrap();
            wr.u32(0).unwrap();
            wr.blob(blob).unwrap();
            wr.end_entry(e).unwrap();
        }
        let bytes = wr.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        assert_eq!(read_changes(rec.section(tag::REGISTRY).unwrap()), Err(Some(1)));
    }
}
