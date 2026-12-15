//! MBR partition tables (ROADMAP IN step 1), read: the master boot
//! record's layout as widely documented, and the structures Windows' disk
//! IOCTLs answer with for an MBR disk (winioctl.h's
//! DRIVE_LAYOUT_INFORMATION_EX with DRIVE_LAYOUT_INFORMATION_MBR,
//! PARTITION_INFORMATION_EX with PARTITION_INFORMATION_MBR). Pure: the
//! caller (`nt::disk`) reads sector 0. Host-tested.
//!
//! Sector 0: boot code, the 32-bit disk signature at 440, four 16-byte
//! entries from 446 (boot indicator 0x00 or 0x80, CHS start, partition
//! type, CHS end, first LBA, sector count; the CHS fields are not used),
//! the boot signature 0x55 0xAA at 510. A type of 0 is an unused entry.
//! An entry of type 0xEE is a GPT's protective MBR (`nt::gpt` reads that
//! disk).
//!
//! As Windows reports it (Microsoft's documentation of
//! DRIVE_LAYOUT_INFORMATION_EX): PartitionCount is a multiple of 4, here
//! always 4 (the four entries in table order, unused ones with type
//! PARTITION_ENTRY_UNUSED); the partitions that are not unused or
//! containers are numbered from 1 in that order.

use alloc::vec::Vec;

use super::gpt::{LAYOUT_HEADER, PARTITION_INFO, SECTOR, STYLE_MBR};
use super::status::NtStatus;

/// One used entry of the table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    /// The boot indicator was 0x80 (the active partition).
    pub boot: bool,
    pub kind: u8,
    pub first: u32,
    pub sectors: u32,
}

/// A disk's MBR: its signature and its four entries in table order (None:
/// unused).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Mbr {
    pub signature: u32,
    pub slots: [Option<Entry>; 4],
}

/// What sector 0 holds.
#[derive(Clone, PartialEq, Eq, Debug)]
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
/// partitions in a chain of extended boot records.
pub fn is_container(kind: u8) -> bool {
    kind == 0x05 || kind == 0x0f
}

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
        *slot = Some(Entry { boot: e[0] == 0x80, kind: e[4], first, sectors: count });
    }
    for (i, a) in slots.iter().enumerate() {
        for b in &slots[i + 1..] {
            if let (Some(a), Some(b)) = (a, b) {
                let (a0, a1) = (u64::from(a.first), u64::from(a.first) + u64::from(a.sectors));
                let (b0, b1) = (u64::from(b.first), u64::from(b.first) + u64::from(b.sectors));
                if a0 < b1 && b0 < a1 {
                    return Sector0::Invalid("overlapping entries");
                }
            }
        }
    }
    Sector0::Mbr(Mbr { signature: u32_at(s, 440), slots })
}

impl Mbr {
    /// The partitions Windows numbers (neither unused nor containers), as
    /// (number, entry), in table order from 1.
    pub fn partitions(&self) -> impl Iterator<Item = (u32, Entry)> + '_ {
        self.slots
            .iter()
            .flatten()
            .filter(|e| !is_container(e.kind))
            .zip(1u32..)
            .map(|(e, n)| (n, *e))
    }

    /// Each slot's number: 0 for an unused entry or a container.
    fn numbers(&self) -> [u32; 4] {
        let mut out = [0; 4];
        let mut next = 1;
        for (n, slot) in out.iter_mut().zip(&self.slots) {
            if let Some(e) = slot
                && !is_container(e.kind)
            {
                *n = next;
                next += 1;
            }
        }
        out
    }
}

/// One PARTITION_INFORMATION_EX of an MBR disk into `b` (144 zeroed
/// bytes): PartitionStyle MBR, StartingOffset, PartitionLength,
/// PartitionNumber, then PARTITION_INFORMATION_MBR at 32: PartitionType,
/// BootIndicator, RecognizedPartition, HiddenSectors (the first LBA: the
/// sectors before the partition). PartitionId stays zero (a limit).
fn put_entry(b: &mut [u8], e: Option<&Entry>, number: u32) {
    b[0..4].copy_from_slice(&STYLE_MBR.to_le_bytes());
    let Some(e) = e else { return };
    let sector = SECTOR as u64;
    b[8..16].copy_from_slice(&(u64::from(e.first) * sector).to_le_bytes());
    b[16..24].copy_from_slice(&(u64::from(e.sectors) * sector).to_le_bytes());
    b[24..28].copy_from_slice(&number.to_le_bytes());
    b[32] = e.kind;
    b[33] = e.boot.into();
    b[34] = is_recognized(e.kind).into();
    b[36..40].copy_from_slice(&e.first.to_le_bytes());
}

fn zeroed(len: usize) -> Result<Vec<u8>, NtStatus> {
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| NtStatus::NO_MEMORY)?;
    out.resize(len, 0);
    Ok(out)
}

/// IOCTL_DISK_GET_DRIVE_LAYOUT_EX's answer for an MBR disk: the header
/// (PartitionStyle MBR, PartitionCount 4, Signature; CheckSum 0, a limit)
/// and the four entries.
pub fn layout(mbr: &Mbr) -> Result<Vec<u8>, NtStatus> {
    let mut out = zeroed(LAYOUT_HEADER + 4 * PARTITION_INFO)?;
    out[0..4].copy_from_slice(&STYLE_MBR.to_le_bytes());
    out[4..8].copy_from_slice(&4u32.to_le_bytes());
    out[8..12].copy_from_slice(&mbr.signature.to_le_bytes());
    for (i, (slot, number)) in mbr.slots.iter().zip(mbr.numbers()).enumerate() {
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
        assert_eq!(m.slots[0], Some(Entry { boot: true, kind: 7, first: 2048, sectors: 32768 }));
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
        assert_eq!(m.numbers(), [0, 0, 1, 2]);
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
}
