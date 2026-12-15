//! A disk's partitions as IOCTL_DISK_GET_DRIVE_LAYOUT_EX answers them
//! (winioctl.h's DRIVE_LAYOUT_INFORMATION_EX and PARTITION_INFORMATION_EX,
//! Microsoft's documentation), and the free space between them: what a
//! free-space install (ROADMAP IN step 4, ARCHITECTURE "Installing gala
//! onto a disk") lays gala's partitions into, and what the installers
//! list for a disk.
//!
//! The free space of a GPT disk is its usable range (the layout's
//! StartingUsableOffset and UsableLength: between the primary entry array
//! and the backup one) less every partition, cut to whole MiB at both
//! ends: a partition gala makes starts and ends on a MiB, as Windows'
//! own do. An MBR or RAW disk has no free space here: gala writes GPT
//! tables only, and a disk with no table may hold a volume without one.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::install::{ESP_TYPE, GALA_C_TYPE, LAYOUT_HEADER, MIB, PARTITION, STYLE_GPT};

pub const STYLE_MBR: u32 = 0;
pub const STYLE_RAW: u32 = 2;
/// The most partitions a layout is read with (a GPT's usual array).
pub const MAX_PARTITIONS: usize = 128;

/// One partition of a layout: its number, where it is, its type and id
/// (a GPT's; an MBR's type byte is `kind[0]`), and its
/// PARTITION_INFORMATION_EX as the disk answered it (what a new layout
/// gives back unchanged, so the partition is kept as it is).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub number: u32,
    pub start: u64,
    pub length: u64,
    pub kind: [u8; 16],
    pub id: [u8; 16],
    pub raw: [u8; PARTITION],
}

impl Entry {
    pub fn end(&self) -> u64 {
        self.start + self.length
    }
}

/// A run of free space: its first byte and its length (whole MiB).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub start: u64,
    pub length: u64,
}

impl Run {
    pub fn end(&self) -> u64 {
        self.start + self.length
    }

    /// "446 MiB at 33 MiB".
    pub fn text(&self) -> String {
        format!("{} MiB at {} MiB", self.length / MIB, self.start / MIB)
    }
}

/// A disk's layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub style: u32,
    /// A GPT's disk GUID, first usable byte, usable bytes and the most
    /// entries its array holds (0 for other styles).
    pub disk_id: [u8; 16],
    pub usable_start: u64,
    pub usable_length: u64,
    pub max_partitions: u32,
    /// The partitions with a length, in the order the disk listed them.
    pub partitions: Vec<Entry>,
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).map_or(0, |v| {
        let mut a = [0u8; 8];
        a.copy_from_slice(v);
        u64::from_le_bytes(a)
    })
}

fn guid_at(b: &[u8], at: usize) -> [u8; 16] {
    let mut g = [0u8; 16];
    if let Some(v) = b.get(at..at + 16) {
        g.copy_from_slice(v);
    }
    g
}

impl Layout {
    /// Reads a DRIVE_LAYOUT_INFORMATION_EX (None: shorter than its
    /// header, or no memory). Entries past the buffer are not read;
    /// those without a length (an MBR's unused slots) are left out.
    pub fn parse(b: &[u8]) -> Option<Layout> {
        if b.len() < LAYOUT_HEADER {
            return None;
        }
        let style = u32_at(b, 0);
        let count = (u32_at(b, 4) as usize).min(MAX_PARTITIONS);
        let gpt = style == STYLE_GPT;
        let mut partitions = Vec::new();
        partitions.try_reserve(count).ok()?;
        for i in 0..count {
            let at = LAYOUT_HEADER + i * PARTITION;
            let Some(e) = b.get(at..at + PARTITION) else { break };
            let length = u64_at(e, 16);
            if length == 0 {
                continue;
            }
            let mut raw = [0u8; PARTITION];
            raw.copy_from_slice(e);
            let kind = if gpt {
                guid_at(e, 32)
            } else {
                let mut k = [0u8; 16];
                k[0] = e[32];
                k
            };
            partitions.push(Entry {
                number: u32_at(e, 24),
                start: u64_at(e, 8),
                length,
                kind,
                id: if gpt { guid_at(e, 48) } else { [0; 16] },
                raw,
            });
        }
        Some(Layout {
            style,
            disk_id: if gpt { guid_at(b, 8) } else { [0; 16] },
            usable_start: if gpt { u64_at(b, 24) } else { 0 },
            usable_length: if gpt { u64_at(b, 32) } else { 0 },
            max_partitions: if gpt { u32_at(b, 40) } else { 0 },
            partitions,
        })
    }

    pub fn gpt(&self) -> bool {
        self.style == STYLE_GPT
    }

    /// gala's C: partition, if the disk has one (a GPT's).
    pub fn gala_c(&self) -> Option<&Entry> {
        self.partitions.iter().find(|p| self.gpt() && p.kind == GALA_C_TYPE)
    }

    /// The EFI system partition (a GPT's first, by its number).
    pub fn esp(&self) -> Option<&Entry> {
        self.partitions.iter().filter(|p| self.gpt() && p.kind == ESP_TYPE).min_by_key(|p| p.number)
    }

    /// The free runs of a GPT disk, in disk order, each whole MiB (none
    /// for another style, or with no memory).
    pub fn free_runs(&self) -> Vec<Run> {
        let mut runs = Vec::new();
        if !self.gpt() {
            return runs;
        }
        let mut taken: Vec<(u64, u64)> = Vec::new();
        if taken.try_reserve(self.partitions.len()).is_err() {
            return runs;
        }
        taken.extend(self.partitions.iter().map(|p| (p.start, p.end())));
        taken.sort_unstable();
        let end = self.usable_start + self.usable_length;
        let mut at = self.usable_start;
        for (start, stop) in taken.iter().copied().chain(core::iter::once((end, end))) {
            let (first, last) = (at.div_ceil(MIB) * MIB, start.min(end) / MIB * MIB);
            if last > first {
                if runs.try_reserve(1).is_err() {
                    return runs;
                }
                runs.push(Run { start: first, length: last - first });
            }
            at = at.max(stop);
        }
        runs
    }

    /// The largest free run (the first of equals).
    pub fn largest_free(&self) -> Option<Run> {
        self.free_runs().into_iter().fold(None, |best: Option<Run>, r| match best {
            Some(b) if b.length >= r.length => Some(b),
            _ => Some(r),
        })
    }

    /// The free space from `at` (a byte offset) to the end of the free run
    /// that holds it, whole MiB.
    pub fn free_from(&self, at: u64) -> Option<Run> {
        let at = at.div_ceil(MIB) * MIB;
        self.free_runs()
            .into_iter()
            .find(|r| r.start <= at && at < r.end())
            .map(|r| Run { start: at, length: r.end() - at })
    }

    /// The free runs as a person reads them: "446 MiB at 33 MiB, 2 MiB
    /// at 500 MiB", or "none".
    pub fn free_text(&self) -> String {
        let runs = self.free_runs();
        if runs.is_empty() {
            return String::from("none");
        }
        let parts: Vec<String> = runs.iter().map(Run::text).collect();
        parts.join(", ")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::vec;

    /// A GPT layout of a disk of `mib` MiB (usable from LBA 34 to the
    /// 34th sector from the end) with `parts`: (type, first MiB, MiB).
    pub(crate) fn gpt(mib: u64, parts: &[([u8; 16], u64, u64)]) -> Vec<u8> {
        let mut l = vec![0u8; LAYOUT_HEADER + PARTITION * parts.len()];
        l[0..4].copy_from_slice(&STYLE_GPT.to_le_bytes());
        l[4..8].copy_from_slice(&(parts.len() as u32).to_le_bytes());
        l[8..24].copy_from_slice(&[0xd1; 16]);
        l[24..32].copy_from_slice(&(34u64 * 512).to_le_bytes());
        l[32..40].copy_from_slice(&((mib << 20) - 68 * 512).to_le_bytes());
        l[40..44].copy_from_slice(&128u32.to_le_bytes());
        for (i, (kind, first, len)) in parts.iter().enumerate() {
            let at = LAYOUT_HEADER + i * PARTITION;
            l[at..at + 4].copy_from_slice(&STYLE_GPT.to_le_bytes());
            l[at + 8..at + 16].copy_from_slice(&(first << 20).to_le_bytes());
            l[at + 16..at + 24].copy_from_slice(&(len << 20).to_le_bytes());
            l[at + 24..at + 28].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            l[at + 32..at + 48].copy_from_slice(kind);
            l[at + 48..at + 64].copy_from_slice(&[0x10 + i as u8; 16]);
        }
        l
    }

    const DATA: [u8; 16] = [0xa2; 16];

    #[test]
    fn free_runs_are_the_gaps_in_whole_mib() {
        // 512 MiB: a partition at 1 MiB (32 MiB), one at 480 MiB (31 MiB).
        let l = Layout::parse(&gpt(512, &[(DATA, 1, 32), (DATA, 480, 31)])).unwrap();
        assert_eq!(l.partitions.len(), 2);
        assert_eq!((l.partitions[1].number, l.partitions[1].start), (2, 480 << 20));
        // Before the first: LBA 34 up to 1 MiB is less than a MiB once
        // cut. Between: 33 to 480. After: 511 to the usable end (512 MiB
        // less 34 sectors), less than a MiB.
        assert_eq!(l.free_runs(), [Run { start: 33 << 20, length: 447 << 20 }]);
        assert_eq!(l.largest_free(), Some(Run { start: 33 << 20, length: 447 << 20 }));
        assert_eq!(l.free_text(), "447 MiB at 33 MiB");
        // From a MiB inside a run to its end; outside any, none.
        assert_eq!(l.free_from(100 << 20), Some(Run { start: 100 << 20, length: 380 << 20 }));
        assert_eq!(l.free_from(10 << 20), None);
        assert_eq!(l.free_from(500 << 20), None);
    }

    #[test]
    fn an_empty_gpt_is_all_free_and_the_largest_run_wins() {
        let l = Layout::parse(&gpt(64, &[])).unwrap();
        assert_eq!(l.free_runs(), [Run { start: 1 << 20, length: 62 << 20 }]);
        let l = Layout::parse(&gpt(512, &[(DATA, 10, 10), (DATA, 100, 10)])).unwrap();
        let runs = l.free_runs();
        assert_eq!(runs.len(), 3);
        assert_eq!(l.largest_free(), Some(Run { start: 110 << 20, length: 401 << 20 }));
        // Partitions listed out of disk order are sorted for the gaps.
        let l = Layout::parse(&gpt(512, &[(DATA, 100, 10), (DATA, 10, 10)])).unwrap();
        assert_eq!(l.free_runs(), runs);
    }

    #[test]
    fn esp_and_gala_c_are_a_gpts_only() {
        let l = Layout::parse(&gpt(512, &[(DATA, 1, 32), (ESP_TYPE, 40, 100)])).unwrap();
        assert_eq!(l.esp().map(|e| e.number), Some(2));
        assert!(l.gala_c().is_none());
        let mut mbr = gpt(512, &[(GALA_C_TYPE, 1, 32)]);
        mbr[0..4].copy_from_slice(&STYLE_MBR.to_le_bytes());
        let l = Layout::parse(&mbr).unwrap();
        assert!(l.gala_c().is_none() && l.esp().is_none());
        assert!(l.free_runs().is_empty());
        assert_eq!(l.free_text(), "none");
        assert_eq!(Layout::parse(&[0u8; 8]), None);
    }
}
