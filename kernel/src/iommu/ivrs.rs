//! What the IVRS says about devices (AMD I/O Virtualization Technology
//! (IOMMU) Specification, document 48882, "IVHD Device Entries" and
//! "IVMD"): which unit serves a device id, the id its requests reach
//! the unit with (an alias: a device behind a conventional PCI bridge
//! uses the bridge's), and the memory ranges a device must still reach
//! once it is in a domain of its own (IVMD unity and exclusion ranges).
//! Pure decisions over `boot::acpi::Ivrs`, host-tested; `iommu` acts on
//! them.

use crate::boot::acpi::{DeviceEntryKind, IvhdDevice, Ivmd, Ivrs};
use core::fmt;

/// How a device reaches an IOMMU, by the IVRS's word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Served {
    /// The unit's registers' base.
    pub unit: u64,
    /// The id its requests carry: its own, or its alias's.
    pub requester: u16,
    /// The entry that says so.
    pub entry: IvhdDevice,
}

/// How specific an entry is: one device over a range over "all".
fn rank(d: &IvhdDevice) -> u8 {
    match d.kind {
        DeviceEntryKind::All => 0,
        _ if d.first != d.last => 1,
        _ => 2,
    }
}

/// The unit that serves device `device` (segment 0) and the id its
/// requests carry, from the device entries of the blocks read: the most
/// specific entry that covers it (the specification forbids an alias
/// entry and an ordinary one for the same device in a block, so this
/// only decides between "all", a range and a select); none if no unit's
/// entries name it (no IOMMU sees its requests).
pub fn serving(ivrs: &Ivrs, device: u16) -> Option<Served> {
    let mut best: Option<Served> = None;
    for d in ivrs.devices.iter().flatten() {
        if !(d.first..=d.last).contains(&device)
            || matches!(d.kind, DeviceEntryKind::Special { .. })
        {
            continue;
        }
        let Some(unit) = ivrs.iommus.get(usize::from(d.block)).copied().flatten() else {
            continue;
        };
        if unit.segment != 0 || unit.base == 0 {
            continue;
        }
        if best.is_some_and(|b| rank(&b.entry) >= rank(d)) {
            continue;
        }
        best = Some(Served { unit: unit.base, requester: d.alias.unwrap_or(device), entry: *d });
    }
    best
}

/// Whether the IVRS names an I/O APIC (a special entry of variety 1), as
/// the specification has it do for every one ("IVHD Special Device
/// Entry": the I/O APIC's interrupts reach the IOMMU with that id); one
/// that names none describes no interrupt remapping, and gala leaves it
/// off (QEMU's amd-iommu names its I/O APIC only with intremap=on).
pub fn names_ioapic(ivrs: &Ivrs) -> bool {
    ivrs.devices
        .iter()
        .flatten()
        .any(|d| matches!(d.kind, DeviceEntryKind::Special { variety: 1, .. }))
}

/// What a memory definition block asks of a domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryRule {
    /// Mapped one to one: Unity, IR or IW without Unity (any I/O
    /// address would do, and gala's domains map pages at their own
    /// address anyway), or an exclusion range (which the device reaches
    /// untranslated); readable, writable if `write`.
    Identity { write: bool },
    /// Not to be mapped (IR, IW and Unity clear): a domain of gala's
    /// maps only what drivers allocate, which never includes the
    /// firmware's ranges, so nothing to do.
    Never,
    /// Unity with neither IR nor IW, which the specification forbids:
    /// ignored, and logged.
    Invalid,
}

/// The rule of IVMD `m` (Table 103).
pub fn rule(m: &Ivmd) -> MemoryRule {
    let read = m.flags & Ivmd::READ != 0;
    let write = m.flags & Ivmd::WRITE != 0;
    if m.flags & Ivmd::EXCLUSION != 0 {
        return MemoryRule::Identity { write: true };
    }
    match (read || write, m.flags & Ivmd::UNITY != 0) {
        (false, false) => MemoryRule::Never,
        (false, true) => MemoryRule::Invalid,
        // IW alone: the I/O page tables have no write-only page, so the
        // page is readable too.
        (true, _) => MemoryRule::Identity { write },
    }
}

/// The pages of IVMD `m` (its start rounded down, its end up to 4 KiB,
/// as the specification allows): (first page's address, pages); none for
/// an empty range or one past 48-bit I/O addresses (`format::IOVA_BITS`).
pub fn pages(m: &Ivmd) -> Option<(u64, u64)> {
    let end = m.start.checked_add(m.length)?.checked_add(0xfff)? & !0xfff;
    let start = m.start & !0xfff;
    if end <= start || end > 1 << super::format::IOVA_BITS {
        return None;
    }
    Some((start, (end - start) / 4096))
}

/// Each IVMD block that applies to a device whose own id is `device` and
/// whose requests carry `requester` (an IVMD may name either), with its
/// rule.
pub fn memory_for(
    ivrs: &Ivrs,
    device: u16,
    requester: u16,
) -> impl Iterator<Item = (Ivmd, MemoryRule)> + '_ {
    ivrs.memory.iter().flatten().filter_map(move |m| {
        let covers = |id: u16| (m.first..=m.last).contains(&id);
        (covers(device) || covers(requester)).then(|| (*m, rule(m)))
    })
}

/// An entry's kind for the log.
pub struct Kind(pub DeviceEntryKind);

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            DeviceEntryKind::All => f.write_str("all"),
            DeviceEntryKind::Select => f.write_str("select"),
            DeviceEntryKind::Range => f.write_str("range"),
            DeviceEntryKind::AliasSelect => f.write_str("alias select"),
            DeviceEntryKind::AliasRange => f.write_str("alias range"),
            DeviceEntryKind::ExtendedSelect => f.write_str("extended select"),
            DeviceEntryKind::ExtendedRange => f.write_str("extended range"),
            DeviceEntryKind::Special { variety: 1, handle } => {
                write!(f, "special: I/O APIC {handle}")
            }
            DeviceEntryKind::Special { variety: 2, handle } => write!(f, "special: HPET {handle}"),
            DeviceEntryKind::Special { variety, handle } => {
                write!(f, "special: variety {variety} handle {handle}")
            }
            DeviceEntryKind::Acpi => f.write_str("ACPI device"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::acpi::AmdIommu;

    fn unit(base: u64, block_type: u8) -> Option<AmdIommu> {
        Some(AmdIommu { base, block_type, used: true, ..AmdIommu::default() })
    }

    fn entry(block: u8, kind: DeviceEntryKind, first: u16, last: u16) -> IvhdDevice {
        IvhdDevice { block, kind, first, last, ..IvhdDevice::default() }
    }

    fn ivrs(devices: &[IvhdDevice], memory: &[Ivmd]) -> Ivrs {
        let mut ivrs = Ivrs::default();
        ivrs.iommus[0] = unit(0xa000, 0x40);
        ivrs.iommus[1] = unit(0xb000, 0x40);
        for (slot, d) in ivrs.devices.iter_mut().zip(devices) {
            *slot = Some(*d);
        }
        for (slot, m) in ivrs.memory.iter_mut().zip(memory) {
            *slot = Some(*m);
        }
        ivrs
    }

    #[test]
    fn the_most_specific_entry_names_the_unit_and_the_requester() {
        use DeviceEntryKind::*;
        let alias = IvhdDevice { alias: Some(0x0200), ..entry(0, AliasRange, 0x0300, 0x03ff) };
        let ivrs = ivrs(
            &[
                entry(0, All, 0, 0xffff),
                entry(1, Range, 0x4000, 0x7fff),
                entry(1, Select, 0x0010, 0x0010),
                alias,
                entry(0, Special { variety: 1, handle: 0x21 }, 0x00a0, 0x00a0),
            ],
            &[],
        );
        let s = |d| serving(&ivrs, d).map(|s| (s.unit, s.requester, s.entry.kind));
        assert_eq!(s(0x0008), Some((0xa000, 0x0008, All)));
        assert_eq!(s(0x0010), Some((0xb000, 0x0010, Select)));
        assert_eq!(s(0x4100), Some((0xb000, 0x4100, Range)));
        assert_eq!(s(0x0308), Some((0xa000, 0x0200, AliasRange)));
        // A special entry is about interrupts, not a device's DMA.
        assert_eq!(s(0x00a0), Some((0xa000, 0x00a0, All)));
        // No entry: no unit sees it.
        let none = super::tests::ivrs(&[entry(0, Select, 0x10, 0x10)], &[]);
        assert_eq!(serving(&none, 0x18), None);
        // An entry of a block on another segment, or of a block not kept.
        let mut other = super::tests::ivrs(&[entry(0, All, 0, 0xffff)], &[]);
        other.iommus[0] = Some(AmdIommu { segment: 1, ..other.iommus[0].unwrap() });
        assert_eq!(serving(&other, 0x18), None);
        let lost = super::tests::ivrs(&[entry(9, All, 0, 0xffff)], &[]);
        assert_eq!(serving(&lost, 0x18), None);
    }

    #[test]
    fn interrupt_remapping_needs_an_io_apic_named() {
        use DeviceEntryKind::*;
        let hpet = entry(0, Special { variety: 2, handle: 0 }, 0x00a8, 0x00a8);
        let ioapic = entry(0, Special { variety: 1, handle: 0 }, 0x00a0, 0x00a0);
        assert!(!names_ioapic(&ivrs(&[entry(0, All, 0, 0xffff), hpet], &[])));
        assert!(names_ioapic(&ivrs(&[entry(0, All, 0, 0xffff), hpet, ioapic], &[])));
    }

    fn ivmd(flags: u8, first: u16, last: u16, start: u64, length: u64) -> Ivmd {
        Ivmd { block_type: 0x22, flags, first, last, start, length }
    }

    #[test]
    fn memory_blocks_by_their_flags() {
        assert_eq!(rule(&ivmd(0b0111, 0, 0, 0, 0)), MemoryRule::Identity { write: true });
        assert_eq!(rule(&ivmd(0b0011, 0, 0, 0, 0)), MemoryRule::Identity { write: false });
        assert_eq!(rule(&ivmd(0b0101, 0, 0, 0, 0)), MemoryRule::Identity { write: true });
        assert_eq!(rule(&ivmd(0b0110, 0, 0, 0, 0)), MemoryRule::Identity { write: true });
        assert_eq!(rule(&ivmd(0b0000, 0, 0, 0, 0)), MemoryRule::Never);
        assert_eq!(rule(&ivmd(0b0001, 0, 0, 0, 0)), MemoryRule::Invalid);
        // Exclusion: IR, IW and Unity are ignored.
        assert_eq!(rule(&ivmd(0b1000, 0, 0, 0, 0)), MemoryRule::Identity { write: true });
    }

    #[test]
    fn memory_blocks_round_to_pages_and_name_devices() {
        assert_eq!(pages(&ivmd(7, 0, 0, 0x7f00_0800, 0x1000)), Some((0x7f00_0000, 2)));
        assert_eq!(pages(&ivmd(7, 0, 0, 0x7f00_0000, 0x2000)), Some((0x7f00_0000, 2)));
        assert_eq!(pages(&ivmd(7, 0, 0, 0x7f00_0000, 0)), None);
        assert_eq!(pages(&ivmd(7, 0, 0, u64::MAX - 0x800, 0x1000)), None);
        assert_eq!(pages(&ivmd(7, 0, 0, 1 << 48, 0x1000)), None);
        let ivrs = ivrs(
            &[],
            &[ivmd(7, 0x0100, 0x0100, 0x1000, 0x1000), ivmd(3, 0x0200, 0x02ff, 0x5000, 0x1000)],
        );
        let starts = |d, r| memory_for(&ivrs, d, r).map(|(m, _)| m.start).collect::<Vec<_>>();
        assert_eq!(starts(0x0100, 0x0100), [0x1000]);
        // Named by the requester (an alias) or the device's own id.
        assert_eq!(starts(0x0308, 0x0200), [0x5000]);
        assert_eq!(starts(0x0210, 0x0400), [0x5000]);
        assert!(starts(0x0300, 0x0300).is_empty());
    }
}
