//! MBR partition tables (ROADMAP IN step 1), read: the master boot
//! record's layout as widely documented, and the structures Windows' disk
//! IOCTLs answer with for an MBR disk (winioctl.h's
//! DRIVE_LAYOUT_INFORMATION_EX with DRIVE_LAYOUT_INFORMATION_MBR,
//! PARTITION_INFORMATION_EX with PARTITION_INFORMATION_MBR). Pure: the
//! caller (`nt::disk`) reads sector 0, and the extended boot records
//! through the function it hands `read_logical`. Host-tested.
//!
//! Sector 0: boot code, the 32-bit disk signature at 440, four 16-byte
//! entries from 446 (boot indicator 0x00 or 0x80, CHS start, partition
//! type, CHS end, first LBA, sector count; the CHS fields are not used),
//! the boot signature 0x55 0xAA at 510. A type of 0 is an unused entry.
//! An entry of type 0xEE is a GPT's protective MBR (`nt::gpt` reads that
//! disk).
//!
//! An extended partition (a container: 0x05 or 0x0F) holds logical
//! partitions in a chain of extended boot records (EBRs), the format as
//! widely documented: the first EBR at the extended partition's first
//! sector, each one sector shaped like an MBR (four entries, 0x55AA)
//! whose entries are a logical partition, its first LBA relative to the
//! EBR, and a container entry, the link to the next EBR, its first LBA
//! relative to the extended partition's start. The chain ends at an EBR
//! without a link.
//!
//! As Windows reports it (Microsoft's documentation of
//! DRIVE_LAYOUT_INFORMATION_EX): PartitionCount is a multiple of 4: sector
//! 0's four entries in table order, then each EBR's four in chain order
//! (unused ones with type PARTITION_ENTRY_UNUSED, links as containers
//! with their absolute offsets); the partitions that are not unused or
//! containers are numbered from 1 in that order, so the primary ones
//! first, then the logical ones in chain order. HiddenSectors is each
//! entry's first LBA as its sector holds it (relative to the EBR for a
//! logical partition, to the extended partition for a link).

use alloc::vec::Vec;

use crate::mm::heap::TryVec;

use super::gpt::{LAYOUT_HEADER, PARTITION_INFO, SECTOR, STYLE_MBR};
use super::status::NtStatus;

/// One used entry of the table or of an EBR.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    /// The boot indicator was 0x80 (the active partition).
    pub boot: bool,
    pub kind: u8,
    /// The first sector on the disk (absolute).
    pub first: u64,
    pub sectors: u32,
    /// The first LBA as the entry holds it (HiddenSectors): `first` in
    /// sector 0, relative to the EBR for a logical partition and to the
    /// extended partition for a link.
    pub hidden: u32,
}

/// One extended boot record of a chain: its sector and its four entries
/// (None: unused).
#[derive(PartialEq, Eq, Debug)]
pub struct Ebr {
    pub lba: u64,
    pub slots: [Option<Entry>; 4],
}

/// Where an extended partition's chain stopped short: the EBR at `ebr`
/// (its sector) was not taken, nor anything after it, because of `why`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rejected {
    /// The extended partition's slot in sector 0.
    pub slot: usize,
    pub ebr: u64,
    pub why: &'static str,
    /// The EBRs of this chain taken before it.
    pub taken: usize,
}

/// A disk's MBR: its signature, its four entries in table order (None:
/// unused) and, once `read_logical` has followed them, the extended
/// partitions' EBRs in chain order and, per slot, where a chain was cut.
#[derive(PartialEq, Eq, Debug)]
pub struct Mbr {
    pub signature: u32,
    pub slots: [Option<Entry>; 4],
    pub ebrs: Vec<Ebr>,
    pub rejected: Vec<Rejected>,
}

/// The most EBRs gala follows on one disk (a bound for a chain that is
/// long without looping; loops are found as such).
pub const MAX_EBRS: usize = 256;

/// What sector 0 holds.
#[derive(PartialEq, Eq, Debug)]
pub enum Sector0 {
    /// No boot signature: no partition table (PARTITION_STYLE_RAW).
    Blank,
    /// A GPT's protective MBR (an entry of type 0xEE).
    Protective,
    /// The boot signature with entries no MBR holds (why): not taken as
    /// a table.
    Invalid(&'static str),
    Mbr(Mbr),
}

/// winioctl.h's PARTITION_EXTENDED and PARTITION_XINT13_EXTENDED: the
/// container partitions (IsContainerPartition), which hold logical
/// partitions in a chain of extended boot records. Linux's extended type
/// (0x85) is not one: Windows does not follow it (that is what the type
/// is for), so it is a partition like any other type.
pub fn is_container(kind: u8) -> bool {
    kind == 0x05 || kind == 0x0f
}

/// Linux's extended partition type, which Windows does not follow.
pub const LINUX_EXTENDED: u8 = 0x85;

/// winioctl.h's IsRecognizedPartition: FAT12 (0x01), FAT16 (0x04), huge
/// FAT (0x06), IFS (0x07), FAT32 (0x0B, 0x0C) and the XINT13 FAT (0x0E).
pub fn is_recognized(kind: u8) -> bool {
    matches!(kind, 0x01 | 0x04 | 0x06 | 0x07 | 0x0b | 0x0c | 0x0e)
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    let mut v = [0u8; 4];
    v.copy_from_slice(&b[at..at + 4]);
    u32::from_le_bytes(v)
}

/// Reads sector 0 (`s`, 512 bytes) of a disk of `sectors` sectors. An
/// entry with a boot indicator other than 0x00 or 0x80, no sectors, LBA 0,
/// an end past the disk's, or that overlaps another makes the table
/// Invalid (the disk is then RAW, as with no table).
pub fn parse(s: &[u8], sectors: u64) -> Sector0 {
    if s.len() < SECTOR || s[510] != 0x55 || s[511] != 0xaa {
        return Sector0::Blank;
    }
    let raw = |i: usize| &s[446 + 16 * i..446 + 16 * (i + 1)];
    if (0..4).any(|i| raw(i)[4] == 0xee) {
        return Sector0::Protective;
    }
    let mut slots = [None; 4];
    for (i, slot) in slots.iter_mut().enumerate() {
        let e = raw(i);
        if e[4] == 0 {
            continue;
        }
        if e[0] != 0 && e[0] != 0x80 {
            return Sector0::Invalid("a boot indicator other than 0x00 or 0x80");
        }
        let (first, count) = (u32_at(e, 8), u32_at(e, 12));
        if count == 0 {
            return Sector0::Invalid("an entry of no sectors");
        }
        if first == 0 {
            return Sector0::Invalid("an entry at LBA 0");
        }
        if u64::from(first) + u64::from(count) > sectors {
            return Sector0::Invalid("an entry past the end of the disk");
        }
        *slot = Some(Entry {
            boot: e[0] == 0x80,
            kind: e[4],
            first: first.into(),
            sectors: count,
            hidden: first,
        });
    }
    for (i, a) in slots.iter().enumerate() {
        for b in &slots[i + 1..] {
            if let (Some(a), Some(b)) = (a, b)
                && overlap(a, b)
            {
                return Sector0::Invalid("overlapping entries");
            }
        }
    }
    Sector0::Mbr(Mbr { signature: u32_at(s, 440), slots, ebrs: Vec::new(), rejected: Vec::new() })
}

/// The two entries share a sector.
fn overlap(a: &Entry, b: &Entry) -> bool {
    let (a0, a1) = (a.first, a.first + u64::from(a.sectors));
    let (b0, b1) = (b.first, b.first + u64::from(b.sectors));
    a0 < b1 && b0 < a1
}

/// Follows each extended partition of `mbr` (its container entries, in
/// slot order) through its chain of EBRs, read with `read` (an LBA, one
/// sector), into `mbr.ebrs`. A chain stops at the first EBR that is not
/// one (`parse_ebr`): a loop back to an EBR already read, more than
/// MAX_EBRS, or what `parse_ebr` refuses; that EBR and the rest of its
/// chain are not taken (the EBRs before it are) and the cut is in
/// `mbr.rejected` for the caller to report. Errors: the read's, and
/// STATUS_NO_MEMORY.
pub fn read_logical(
    mbr: &mut Mbr,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), NtStatus>,
) -> Result<(), NtStatus> {
    for slot in 0..4 {
        let Some(ext) = mbr.slots[slot].filter(|e| is_container(e.kind)) else { continue };
        let mut next = Some(ext.first);
        let mut taken = 0;
        while let Some(at) = next {
            let why = if mbr.ebrs.iter().any(|e| e.lba == at) {
                Some("a link back to an EBR already read (a loop)")
            } else if mbr.ebrs.len() >= MAX_EBRS {
                Some("more EBRs than gala follows")
            } else {
                None
            };
            let ebr = match why {
                Some(why) => Err(why),
                None => {
                    let mut s = [0u8; SECTOR];
                    read(at, &mut s)?;
                    parse_ebr(&s, at, &ext, mbr)
                }
            };
            match ebr {
                Ok((ebr, link)) => {
                    mbr.ebrs.try_push(ebr).map_err(|_| NtStatus::NO_MEMORY)?;
                    taken += 1;
                    next = link;
                }
                Err(why) => {
                    let cut = Rejected { slot, ebr: at, why, taken };
                    mbr.rejected.try_push(cut).map_err(|_| NtStatus::NO_MEMORY)?;
                    next = None;
                }
            }
        }
    }
    Ok(())
}

/// The EBR `s` read at LBA `at` of extended partition `ext`, checked
/// against what `mbr` holds so far: its entries with absolute first
/// sectors, and the next EBR's LBA (None: the last). Refused (why): no
/// boot signature, a boot indicator other than 0x00 or 0x80, an entry of
/// no sectors, a logical partition at the EBR's own sector, outside the
/// extended partition or overlapping a partition or an EBR read before,
/// two links, a link outside the extended partition, an EBR inside a
/// logical partition.
fn parse_ebr(
    s: &[u8],
    at: u64,
    ext: &Entry,
    mbr: &Mbr,
) -> Result<(Ebr, Option<u64>), &'static str> {
    if s.len() < SECTOR || s[510] != 0x55 || s[511] != 0xaa {
        return Err("no boot signature");
    }
    let end = ext.first + u64::from(ext.sectors);
    let logicals = || mbr.ebrs.iter().flat_map(|e| e.slots.iter().flatten());
    if logicals().filter(|e| !is_container(e.kind)).any(|e| {
        let sector = Entry { first: at, sectors: 1, ..*e };
        overlap(e, &sector)
    }) {
        return Err("an EBR inside a logical partition");
    }
    let mut slots = [None; 4];
    let mut link = None;
    for i in 0..4 {
        let e = &s[446 + 16 * i..446 + 16 * (i + 1)];
        if e[4] == 0 {
            continue;
        }
        if e[0] != 0 && e[0] != 0x80 {
            return Err("a boot indicator other than 0x00 or 0x80");
        }
        let (hidden, sectors) = (u32_at(e, 8), u32_at(e, 12));
        if sectors == 0 {
            return Err("an entry of no sectors");
        }
        let container = is_container(e[4]);
        let first = (if container { ext.first } else { at }) + u64::from(hidden);
        let entry = Entry { boot: e[0] == 0x80, kind: e[4], first, sectors, hidden };
        if first + u64::from(sectors) > end {
            return Err(if container {
                "a link outside the extended partition"
            } else {
                "a logical partition outside the extended partition"
            });
        }
        if container {
            if link.is_some() {
                return Err("two links");
            }
            link = Some(first);
        } else {
            if hidden == 0 {
                return Err("a logical partition at its EBR's own sector");
            }
            let ebr_sector = |lba| Entry { first: lba, sectors: 1, ..entry };
            let over_partition = logicals()
                .copied()
                .chain(slots.iter().flatten().copied())
                .filter(|e| !is_container(e.kind))
                .any(|e| overlap(&e, &entry));
            let over_ebr = mbr
                .ebrs
                .iter()
                .map(|e| e.lba)
                .chain(core::iter::once(at))
                .any(|lba| overlap(&ebr_sector(lba), &entry));
            if over_partition || over_ebr {
                return Err("a logical partition overlapping another or an EBR");
            }
        }
        slots[i] = Some(entry);
    }
    Ok((Ebr { lba: at, slots }, link))
}

impl Mbr {
    /// Where the chain of the extended partition in `slot` was cut, if it
    /// was.
    pub fn rejected_at(&self, slot: usize) -> Option<Rejected> {
        self.rejected.iter().find(|r| r.slot == slot).copied()
    }

    /// Every entry in layout order: sector 0's four, then each EBR's.
    fn entries(&self) -> impl Iterator<Item = &Option<Entry>> + '_ {
        self.slots.iter().chain(self.ebrs.iter().flat_map(|e| e.slots.iter()))
    }

    /// The partitions Windows numbers (neither unused nor containers), as
    /// (number, entry), from 1 in layout order: the primary ones in
    /// table order, then the logical ones in chain order.
    pub fn partitions(&self) -> impl Iterator<Item = (u32, Entry)> + '_ {
        self.entries().flatten().filter(|e| !is_container(e.kind)).zip(1u32..).map(|(e, n)| (n, *e))
    }

    /// How many of `partitions` are logical ones.
    pub fn logical(&self) -> usize {
        self.ebrs
            .iter()
            .flat_map(|e| e.slots.iter().flatten())
            .filter(|e| !is_container(e.kind))
            .count()
    }

    /// Each entry's number, in layout order: 0 for an unused entry or a
    /// container.
    fn numbers(&self) -> impl Iterator<Item = u32> + '_ {
        let mut next = 0;
        self.entries().map(move |slot| match slot {
            Some(e) if !is_container(e.kind) => {
                next += 1;
                next
            }
            _ => 0,
        })
    }
}

/// One PARTITION_INFORMATION_EX of an MBR disk into `b` (144 zeroed
/// bytes): PartitionStyle MBR, StartingOffset, PartitionLength,
/// PartitionNumber, then PARTITION_INFORMATION_MBR at 32: PartitionType,
/// BootIndicator, RecognizedPartition, HiddenSectors (the first LBA as
/// the entry holds it: `Entry::hidden`). PartitionId stays zero (a
/// limit).
fn put_entry(b: &mut [u8], e: Option<&Entry>, number: u32) {
    b[0..4].copy_from_slice(&STYLE_MBR.to_le_bytes());
    let Some(e) = e else { return };
    let sector = SECTOR as u64;
    b[8..16].copy_from_slice(&(e.first * sector).to_le_bytes());
    b[16..24].copy_from_slice(&(u64::from(e.sectors) * sector).to_le_bytes());
    b[24..28].copy_from_slice(&number.to_le_bytes());
    b[32] = e.kind;
    b[33] = e.boot.into();
    b[34] = is_recognized(e.kind).into();
    b[36..40].copy_from_slice(&e.hidden.to_le_bytes());
}

fn zeroed(len: usize) -> Result<Vec<u8>, NtStatus> {
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| NtStatus::NO_MEMORY)?;
    out.resize(len, 0);
    Ok(out)
}

/// IOCTL_DISK_GET_DRIVE_LAYOUT_EX's answer for an MBR disk: the header
/// (PartitionStyle MBR, PartitionCount 4 for sector 0 and 4 per EBR,
/// Signature; CheckSum 0, a limit) and the entries in layout order.
pub fn layout(mbr: &Mbr) -> Result<Vec<u8>, NtStatus> {
    let count = 4 + 4 * mbr.ebrs.len();
    let mut out = zeroed(LAYOUT_HEADER + count * PARTITION_INFO)?;
    out[0..4].copy_from_slice(&STYLE_MBR.to_le_bytes());
    out[4..8].copy_from_slice(&(count as u32).to_le_bytes());
    out[8..12].copy_from_slice(&mbr.signature.to_le_bytes());
    for (i, (slot, number)) in mbr.entries().zip(mbr.numbers()).enumerate() {
        let at = LAYOUT_HEADER + i * PARTITION_INFO;
        put_entry(&mut out[at..at + PARTITION_INFO], slot.as_ref(), number);
    }
    Ok(out)
}

/// IOCTL_DISK_GET_PARTITION_INFO_EX's answer for partition `number` of an
/// MBR disk (its layout entry); for the whole disk (0), the disk as one
/// partition of style MBR, number 0. A number the table no longer has:
/// STATUS_INVALID_DEVICE_REQUEST.
pub fn partition_info(mbr: &Mbr, sectors: u64, number: u32) -> Result<Vec<u8>, NtStatus> {
    let mut out = zeroed(PARTITION_INFO)?;
    if number == 0 {
        put_entry(&mut out, None, 0);
        out[16..24].copy_from_slice(&(sectors * SECTOR as u64).to_le_bytes());
        return Ok(out);
    }
    let (_, e) =
        mbr.partitions().find(|(n, _)| *n == number).ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
    put_entry(&mut out, Some(&e), number);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECTORS: u64 = 131072; // 64 MiB

    /// Sector 0 with signature `sig` and `entries` (slot, boot indicator,
    /// type, first LBA, sectors).
    fn sector0(sig: u32, entries: &[(usize, u8, u8, u32, u32)]) -> [u8; 512] {
        let mut s = [0u8; 512];
        s[440..444].copy_from_slice(&sig.to_le_bytes());
        for &(slot, boot, kind, first, count) in entries {
            let e = &mut s[446 + 16 * slot..446 + 16 * (slot + 1)];
            e[0] = boot;
            e[1..4].copy_from_slice(&[0xfe, 0xff, 0xff]);
            e[4] = kind;
            e[5..8].copy_from_slice(&[0xfe, 0xff, 0xff]);
            e[8..12].copy_from_slice(&first.to_le_bytes());
            e[12..16].copy_from_slice(&count.to_le_bytes());
        }
        s[510] = 0x55;
        s[511] = 0xaa;
        s
    }

    fn u64_at(b: &[u8], at: usize) -> u64 {
        u64::from(u32_at(b, at)) | u64::from(u32_at(b, at + 4)) << 32
    }

    fn mbr_of(s: &[u8]) -> Mbr {
        match parse(s, SECTORS) {
            Sector0::Mbr(m) => m,
            other => panic!("not an MBR: {other:?}"),
        }
    }

    #[test]
    fn a_valid_table_is_read_and_laid_out() {
        let s = sector0(0x6a1a_d15c, &[(0, 0x80, 0x07, 2048, 32768), (1, 0, 0x0c, 34816, 65536)]);
        let m = mbr_of(&s);
        assert_eq!(m.signature, 0x6a1a_d15c);
        assert_eq!(
            m.slots[0],
            Some(Entry { boot: true, kind: 7, first: 2048, sectors: 32768, hidden: 2048 })
        );
        assert_eq!((m.slots[2], m.slots[3]), (None, None));
        let l = layout(&m).unwrap();
        assert_eq!(l.len(), 48 + 4 * 144);
        assert_eq!((u32_at(&l, 0), u32_at(&l, 4), u32_at(&l, 8)), (STYLE_MBR, 4, 0x6a1a_d15c));
        let p2 = &l[48 + 144..48 + 288];
        assert_eq!((u64_at(p2, 8), u64_at(p2, 16), u32_at(p2, 24)), (17 << 20, 32 << 20, 2));
        assert_eq!((p2[32], p2[33], p2[34], u32_at(p2, 36)), (0x0c, 0, 1, 34816));
        let p1 = &l[48..48 + 144];
        assert_eq!((p1[32], p1[33], p1[34], u32_at(p1, 36)), (0x07, 1, 1, 2048));
        // Unused slots: all zero (style MBR is 0).
        assert!(l[48 + 288..].iter().all(|&b| b == 0));
        let info = partition_info(&m, SECTORS, 2).unwrap();
        assert_eq!(info[..], *p2);
        assert_eq!(partition_info(&m, SECTORS, 3), Err(NtStatus::INVALID_DEVICE_REQUEST));
        let whole = partition_info(&m, SECTORS, 0).unwrap();
        assert_eq!((u32_at(&whole, 0), u64_at(&whole, 16)), (STYLE_MBR, SECTORS * 512));
    }

    #[test]
    fn an_empty_table_has_four_unused_entries() {
        let m = mbr_of(&sector0(0x1234_5678, &[]));
        assert_eq!(m.slots, [None; 4]);
        assert_eq!(m.partitions().count(), 0);
        let l = layout(&m).unwrap();
        assert_eq!((u32_at(&l, 0), u32_at(&l, 4), u32_at(&l, 8)), (STYLE_MBR, 4, 0x1234_5678));
        assert!(l[48..].iter().all(|&b| b == 0));
    }

    #[test]
    fn numbers_skip_unused_slots_and_containers() {
        let s = sector0(
            1,
            &[(0, 0, 0x05, 2048, 2048), (2, 0, 0x83, 4096, 2048), (3, 0, 0x07, 8192, 2048)],
        );
        let m = mbr_of(&s);
        assert_eq!(m.numbers().collect::<Vec<_>>(), [0, 0, 1, 2]);
        let parts: Vec<_> = m.partitions().map(|(n, e)| (n, e.first)).collect();
        assert_eq!(parts, [(1, 4096), (2, 8192)]);
        let l = layout(&m).unwrap();
        // The container is reported in its slot with number 0; a type
        // IsRecognizedPartition does not name is not recognized.
        let ext = &l[48..48 + 144];
        assert_eq!((u32_at(ext, 24), ext[32], ext[34]), (0, 0x05, 0));
        let linux = &l[48 + 288..48 + 432];
        assert_eq!((u32_at(linux, 24), linux[32], linux[34]), (1, 0x83, 0));
    }

    #[test]
    fn a_protective_mbr_is_the_gpts() {
        let s = sector0(0, &[(0, 0, 0xee, 1, (SECTORS - 1) as u32)]);
        assert_eq!(parse(&s, SECTORS), Sector0::Protective);
        // Anywhere in the table.
        let s = sector0(0, &[(0, 0, 0x07, 2048, 2048), (3, 0, 0xee, 1, 100)]);
        assert_eq!(parse(&s, SECTORS), Sector0::Protective);
    }

    #[test]
    fn without_the_boot_signature_there_is_no_table() {
        let mut s = sector0(1, &[(0, 0x80, 0x07, 2048, 32768)]);
        s[511] = 0;
        assert_eq!(parse(&s, SECTORS), Sector0::Blank);
        s[510] = 0;
        s[511] = 0xaa;
        assert_eq!(parse(&s, SECTORS), Sector0::Blank);
        assert_eq!(parse(&[0u8; 512], SECTORS), Sector0::Blank);
    }

    #[test]
    fn entries_no_mbr_holds_make_it_invalid() {
        let bad = |entries: &[(usize, u8, u8, u32, u32)]| parse(&sector0(1, entries), SECTORS);
        assert!(matches!(
            bad(&[(0, 0, 7, 2048, 4096), (1, 0, 7, 4095, 100)]),
            Sector0::Invalid("overlapping entries")
        ));
        // One inside another, in either order.
        assert!(matches!(
            bad(&[(0, 0, 7, 4096, 10), (2, 0, 0x0c, 2048, 8192)]),
            Sector0::Invalid("overlapping entries")
        ));
        // Adjacent ones do not overlap.
        assert!(matches!(bad(&[(0, 0, 7, 2048, 2048), (1, 0, 7, 4096, 100)]), Sector0::Mbr(_)));
        assert!(matches!(bad(&[(0, 0x01, 7, 2048, 2048)]), Sector0::Invalid(_)));
        assert!(matches!(bad(&[(0, 0, 7, 2048, 0)]), Sector0::Invalid(_)));
        assert!(matches!(bad(&[(0, 0, 7, 0, 10)]), Sector0::Invalid(_)));
        assert!(matches!(
            bad(&[(0, 0, 7, 2048, SECTORS as u32 - 2047)]),
            Sector0::Invalid("an entry past the end of the disk")
        ));
        assert!(matches!(bad(&[(0, 0, 7, 2048, SECTORS as u32 - 2048)]), Sector0::Mbr(_)));
        // An unused entry's other fields are not looked at.
        assert!(matches!(bad(&[(0, 0x12, 0, 0, 0)]), Sector0::Mbr(_)));
    }

    /// The disk of `sector0` and `ebrs` (LBA, sector), read as `read_logical`
    /// reads: a sector not given reads as zeros.
    fn chain(s0: &[u8], ebrs: &[(u64, [u8; 512])]) -> Mbr {
        let mut m = mbr_of(s0);
        read_logical(&mut m, |lba, buf| {
            let zero = [0u8; 512];
            let s = ebrs.iter().find(|e| e.0 == lba).map_or(&zero, |e| &e.1);
            buf.copy_from_slice(s);
            Ok(())
        })
        .unwrap();
        m
    }

    /// An EBR: `sector0` without a disk signature.
    fn ebr(entries: &[(usize, u8, u8, u32, u32)]) -> [u8; 512] {
        sector0(0, entries)
    }

    /// mbr_partition_test's disk: two primaries, an extended partition at
    /// 100352 for 24576 sectors with three EBRs, a primary after it.
    fn three_logicals() -> ([u8; 512], [(u64, [u8; 512]); 3]) {
        let s = sector0(
            7,
            &[
                (0, 0x80, 0x07, 2048, 32768),
                (1, 0, 0x0c, 34816, 65536),
                (2, 0, 0x05, 100352, 24576),
                (3, 0, 0x0b, 124928, 6144),
            ],
        );
        let ebrs = [
            (100352, ebr(&[(0, 0, 0x07, 2048, 6144), (1, 0, 0x05, 8192, 8192)])),
            (108544, ebr(&[(0, 0, 0x0c, 2048, 6144), (1, 0, 0x05, 16384, 8192)])),
            (116736, ebr(&[(0, 0, 0x83, 2048, 6144)])),
        ];
        (s, ebrs)
    }

    #[test]
    fn logical_partitions_follow_the_primaries() {
        let (s, ebrs) = three_logicals();
        let m = chain(&s, &ebrs);
        assert!(m.rejected.is_empty());
        assert_eq!(m.ebrs.iter().map(|e| e.lba).collect::<Vec<_>>(), [100352, 108544, 116736]);
        assert_eq!(m.logical(), 3);
        let parts: Vec<_> = m.partitions().map(|(n, e)| (n, e.first, e.hidden, e.kind)).collect();
        assert_eq!(
            parts,
            [
                (1, 2048, 2048, 0x07),
                (2, 34816, 34816, 0x0c),
                (3, 124928, 124928, 0x0b),
                (4, 102400, 2048, 0x07),
                (5, 110592, 2048, 0x0c),
                (6, 118784, 2048, 0x83),
            ]
        );
        let l = layout(&m).unwrap();
        assert_eq!(l.len(), 48 + 16 * 144);
        assert_eq!((u32_at(&l, 0), u32_at(&l, 4), u32_at(&l, 8)), (STYLE_MBR, 16, 7));
        let at = |i: usize| &l[48 + i * 144..48 + (i + 1) * 144];
        // The container in sector 0: number 0, its own LBA hidden.
        let ext = at(2);
        assert_eq!(
            (u64_at(ext, 8), u32_at(ext, 24), ext[32], u32_at(ext, 36)),
            (49 << 20, 0, 5, 100352)
        );
        assert_eq!(u32_at(at(3), 24), 3);
        // EBR 2's entries: the logical partition, absolute offset, relative
        // HiddenSectors; the link at the extended partition's start plus
        // its relative LBA; two unused.
        let p5 = at(8);
        assert_eq!(
            (u64_at(p5, 8), u64_at(p5, 16), u32_at(p5, 24), p5[32], p5[34], u32_at(p5, 36)),
            (54 << 20, 3 << 20, 5, 0x0c, 1, 2048)
        );
        let link = at(9);
        assert_eq!(
            (
                u64_at(link, 8),
                u64_at(link, 16),
                u32_at(link, 24),
                link[32],
                link[34],
                u32_at(link, 36)
            ),
            (57 << 20, 4 << 20, 0, 0x05, 0, 16384)
        );
        assert!(at(10).iter().chain(at(11)).all(|&b| b == 0));
        // The last EBR has no link; its Linux partition is not recognized.
        assert_eq!((u32_at(at(12), 24), at(12)[34]), (6, 0));
        assert!(l[48 + 13 * 144..].iter().all(|&b| b == 0));
        assert_eq!(partition_info(&m, SECTORS, 5).unwrap()[..], *p5);
        assert_eq!(partition_info(&m, SECTORS, 7), Err(NtStatus::INVALID_DEVICE_REQUEST));
    }

    #[test]
    fn a_looping_chain_is_cut_at_the_loop() {
        let (s, mut ebrs) = three_logicals();
        // The last EBR links back to the first.
        ebrs[2].1 = ebr(&[(0, 0, 0x83, 2048, 6144), (1, 0, 0x05, 0, 8192)]);
        let m = chain(&s, &ebrs);
        assert_eq!(m.ebrs.len(), 3);
        assert_eq!(
            m.rejected_at(2),
            Some(Rejected {
                slot: 2,
                ebr: 100352,
                why: "a link back to an EBR already read (a loop)",
                taken: 3
            })
        );
        assert_eq!(m.partitions().count(), 6);
        // An EBR that links to itself.
        ebrs[0].1 = ebr(&[(0, 0, 0x07, 2048, 6144), (1, 0, 0x05, 0, 8192)]);
        let m = chain(&s, &ebrs);
        assert_eq!(m.ebrs.len(), 1);
        assert_eq!(m.rejected_at(2).map(|r| (r.ebr, r.taken)), Some((100352, 1)));
        assert_eq!(m.logical(), 1);
    }

    #[test]
    fn a_chain_that_leaves_the_extended_partition_is_cut() {
        let (s, mut ebrs) = three_logicals();
        let cut = |ebrs: &[(u64, [u8; 512])]| {
            let m = chain(&s, ebrs);
            let r = m.rejected_at(2).unwrap();
            assert_eq!(m.ebrs.len(), r.taken);
            assert_eq!(m.logical(), r.taken);
            (r.ebr, r.why, r.taken)
        };
        // A link past the extended partition's end (into the primary after it).
        ebrs[1].1 = ebr(&[(0, 0, 0x0c, 2048, 6144), (1, 0, 0x05, 24576, 8)]);
        assert_eq!(cut(&ebrs), (108544, "a link outside the extended partition", 1));
        // A logical partition past it.
        ebrs[1].1 = ebr(&[(0, 0, 0x0c, 2048, 14337), (1, 0, 0x05, 16384, 8192)]);
        assert_eq!(cut(&ebrs), (108544, "a logical partition outside the extended partition", 1));
        // An EBR inside the first logical partition.
        ebrs[1].1 = ebr(&[(0, 0, 0x0c, 2048, 6144), (1, 0, 0x05, 3000, 100)]);
        let back = ebrs[2];
        ebrs[2] = (103352, ebr(&[(0, 0, 0x83, 1, 10)]));
        assert_eq!(cut(&ebrs), (103352, "an EBR inside a logical partition", 2));
        // Two logical partitions of one EBR that overlap.
        ebrs[2] = back;
        ebrs[1].1 =
            ebr(&[(0, 0, 0x0c, 2048, 6144), (1, 0, 0x05, 16384, 8192), (2, 0, 0x07, 2049, 10)]);
        assert_eq!(cut(&ebrs), (108544, "a logical partition overlapping another or an EBR", 1));
        // A chain that goes back, whose logical partition covers an EBR
        // read before (the second, at 108544).
        ebrs[0].1 = ebr(&[(0, 0, 0x07, 2048, 100), (1, 0, 0x05, 8192, 8192)]);
        ebrs[1].1 = ebr(&[(0, 0, 0x0c, 2048, 6144), (1, 0, 0x05, 3648, 8192)]);
        ebrs[2] = (104000, ebr(&[(0, 0, 0x83, 100, 5000)]));
        assert_eq!(cut(&ebrs), (104000, "a logical partition overlapping another or an EBR", 2));
        // Two links, a logical partition at the EBR's own sector, a bad
        // boot indicator, no sectors, no boot signature.
        for (bad, why) in [
            (ebr(&[(0, 0, 0x05, 16384, 8192), (1, 0, 0x0f, 20000, 10)]), "two links"),
            (ebr(&[(0, 0, 0x0c, 0, 6144)]), "a logical partition at its EBR's own sector"),
            (ebr(&[(0, 0x7f, 0x0c, 2048, 6144)]), "a boot indicator other than 0x00 or 0x80"),
            (ebr(&[(0, 0, 0x0c, 2048, 0)]), "an entry of no sectors"),
            ([0u8; 512], "no boot signature"),
        ] {
            ebrs[1].1 = bad;
            assert_eq!(cut(&ebrs), (108544, why, 1));
        }
    }

    #[test]
    fn a_long_chain_stops_at_max_ebrs() {
        // An extended partition of 1000 EBRs, each with a one-sector
        // logical partition after it and a link two sectors on.
        let s = sector0(1, &[(0, 0, 0x0f, 2048, 2000)]);
        let mut m = mbr_of(&s);
        read_logical(&mut m, |lba, buf| {
            let next = (lba - 2048 + 2) as u32;
            buf.copy_from_slice(&ebr(&[(0, 0, 0x07, 1, 1), (1, 0, 0x05, next, 2)]));
            Ok(())
        })
        .unwrap();
        assert_eq!(m.ebrs.len(), MAX_EBRS);
        let r = m.rejected_at(0).unwrap();
        assert_eq!(
            (r.ebr, r.why, r.taken),
            (2048 + 2 * MAX_EBRS as u64, "more EBRs than gala follows", MAX_EBRS)
        );
        assert_eq!(layout(&m).unwrap().len(), 48 + (4 + 4 * MAX_EBRS) * 144);
    }

    #[test]
    fn linux_extended_partitions_are_not_followed() {
        let s = sector0(1, &[(0, 0, LINUX_EXTENDED, 2048, 4096), (1, 0, 0x07, 8192, 2048)]);
        let mut m = mbr_of(&s);
        read_logical(&mut m, |_, _| panic!("an EBR read")).unwrap();
        let parts: Vec<_> = m.partitions().map(|(n, e)| (n, e.kind)).collect();
        assert_eq!(parts, [(1, 0x85), (2, 0x07)]);
        assert_eq!(m.ebrs.len(), 0);
    }

    #[test]
    fn an_empty_extended_partition_has_one_ebr_of_unused_entries() {
        let s = sector0(1, &[(1, 0, 0x05, 2048, 4096)]);
        let m = chain(&s, &[(2048, ebr(&[]))]);
        assert_eq!((m.ebrs.len(), m.logical(), m.rejected_at(1)), (1, 0, None));
        let l = layout(&m).unwrap();
        assert_eq!(u32_at(&l, 4), 8);
        assert!(l[48 + 4 * 144..].iter().all(|&b| b == 0));
    }
}
