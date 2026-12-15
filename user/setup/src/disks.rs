//! The machine's disks as both installers list them: `\\.\PhysicalDrive0`
//! to 15, each with its size (IOCTL_DISK_GET_LENGTH_INFO), its model
//! (IOCTL_STORAGE_QUERY_PROPERTY's StorageDeviceProperty: the vendor and
//! product strings) and what is on it (IOCTL_DISK_GET_DRIVE_LAYOUT_EX:
//! how many partitions, and whether one is gala's C:). A disk holding
//! gala's C: is listed and not offered: the machine may run from it.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::install::{
    ERROR_ACCESS_DENIED, GALA_C_TYPE, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_DISK_GET_LENGTH_INFO,
    IOCTL_STORAGE_QUERY_PROPERTY, LAYOUT_HEADER, MIB, PARTITION, Platform, STYLE_GPT, disk_path,
};

/// The disks looked for (`\\.\PhysicalDrive0` on).
pub const MAX_DISKS: u32 = 16;
/// The most partitions a listed disk's layout is read with.
const MAX_PARTITIONS: usize = 128;
/// STORAGE_DEVICE_DESCRIPTOR's fixed part, and the room its strings get.
const DESCRIPTOR: usize = 40;
const DESCRIPTOR_ROOM: usize = 512;

/// A disk as the installers list it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk {
    pub n: u32,
    pub bytes: u64,
    /// Its partitions (0: none, or no table).
    pub partitions: u32,
    /// One of them is gala's C: partition.
    pub gala_c: bool,
    /// The vendor and product the device reports ("" if none).
    pub model: String,
}

impl Disk {
    pub fn mib(&self) -> u64 {
        self.bytes / MIB
    }

    /// Whether the installers offer it.
    pub fn offered(&self) -> bool {
        !self.gala_c
    }

    /// "512 MiB" or "512 MiB, Virtio Block Device".
    pub fn size_and_model(&self) -> String {
        if self.model.is_empty() {
            format!("{} MiB", self.mib())
        } else {
            format!("{} MiB, {}", self.mib(), self.model)
        }
    }

    /// What is on it, for a person choosing.
    pub fn contents(&self) -> String {
        if self.gala_c {
            String::from("gala's C: is on it (not offered: this machine may run from it)")
        } else if self.partitions == 0 {
            String::from("empty")
        } else if self.partitions == 1 {
            String::from("1 partition (erased if chosen)")
        } else {
            format!("{} partitions (erased if chosen)", self.partitions)
        }
    }

    /// Its line in a list: "disk 0: 512 MiB, Virtio Block Device, empty".
    pub fn line(&self) -> String {
        format!("disk {}: {}, {}", self.n, self.size_and_model(), self.contents())
    }
}

/// How many partitions a DRIVE_LAYOUT_INFORMATION_EX has (those with a
/// length), and whether one of them is gala's C: (a GPT's).
pub fn read_layout(layout: &[u8]) -> (u32, bool) {
    let u32_at = |at: usize| {
        layout.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let (style, count) = (u32_at(0), (u32_at(4) as usize).min(MAX_PARTITIONS));
    let (mut partitions, mut gala_c) = (0, false);
    for i in 0..count {
        let at = LAYOUT_HEADER + i * PARTITION;
        let Some(entry) = layout.get(at..at + PARTITION) else { break };
        let length = u64::from_le_bytes(entry[16..24].try_into().unwrap_or([0; 8]));
        if length == 0 {
            continue;
        }
        partitions += 1;
        gala_c |= style == STYLE_GPT && entry[32..48] == GALA_C_TYPE;
    }
    (partitions, gala_c)
}

/// The model in a STORAGE_DEVICE_DESCRIPTOR: its vendor and product
/// strings (NUL-terminated ASCII at their offsets, an offset of 0 being
/// none), trimmed and joined by a space; "" when it has neither.
pub fn read_model(descriptor: &[u8]) -> String {
    let u32_at = |at: usize| {
        descriptor.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let size = (u32_at(4) as usize).min(descriptor.len());
    let text = |offset: u32| -> &str {
        let at = offset as usize;
        if at < DESCRIPTOR || at >= size {
            return "";
        }
        let bytes = &descriptor[at..size];
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        let s = core::str::from_utf8(&bytes[..end]).unwrap_or("");
        if s.bytes().all(|b| (0x20..0x7f).contains(&b)) { s.trim() } else { "" }
    };
    let (vendor, product) = (text(u32_at(12)), text(u32_at(16)));
    match (vendor.is_empty(), product.is_empty()) {
        (false, false) => format!("{vendor} {product}"),
        (false, true) => String::from(vendor),
        _ => String::from(product),
    }
}

/// The machine's disks; Err(ERROR_ACCESS_DENIED) when they need an
/// administrator.
pub fn list<P: Platform>(p: &mut P) -> Result<Vec<Disk>, u32> {
    let mut disks = Vec::new();
    for n in 0..MAX_DISKS {
        let h = match p.open(&disk_path(n)) {
            Ok(h) => h,
            Err(ERROR_ACCESS_DENIED) => return Err(ERROR_ACCESS_DENIED),
            Err(_) => continue,
        };
        let mut length = [0u8; 8];
        let bytes = match p.control(h, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut length) {
            Ok(_) => u64::from_le_bytes(length),
            Err(_) => 0,
        };
        let mut layout = Vec::new();
        let (mut partitions, mut gala_c) = (0, false);
        if layout.try_reserve_exact(LAYOUT_HEADER + PARTITION * MAX_PARTITIONS).is_ok() {
            layout.resize(LAYOUT_HEADER + PARTITION * MAX_PARTITIONS, 0);
            if p.control(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &[], &mut layout).is_ok() {
                (partitions, gala_c) = read_layout(&layout);
            }
        }
        // STORAGE_PROPERTY_QUERY { StorageDeviceProperty, PropertyStandardQuery }.
        let mut descriptor = [0u8; DESCRIPTOR_ROOM];
        let model = match p.control(h, IOCTL_STORAGE_QUERY_PROPERTY, &[0; 12], &mut descriptor) {
            Ok(got) => read_model(&descriptor[..(got as usize).min(DESCRIPTOR_ROOM)]),
            Err(_) => String::new(),
        };
        p.close(h);
        if disks.try_reserve(1).is_err() {
            break;
        }
        disks.push(Disk { n, bytes, partitions, gala_c, model });
    }
    Ok(disks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::tests::Fake;
    use std::vec;

    fn descriptor(vendor: &str, product: &str) -> Vec<u8> {
        let mut d = vec![0u8; DESCRIPTOR];
        d[0..4].copy_from_slice(&40u32.to_le_bytes());
        for (field, s) in [(12, vendor), (16, product)] {
            if s.is_empty() {
                continue;
            }
            let at = d.len() as u32;
            d[field..field + 4].copy_from_slice(&at.to_le_bytes());
            d.extend_from_slice(s.as_bytes());
            d.push(0);
        }
        let size = d.len() as u32;
        d[4..8].copy_from_slice(&size.to_le_bytes());
        d
    }

    fn layout(style: u32, kinds: &[[u8; 16]]) -> Vec<u8> {
        let mut l = vec![0u8; LAYOUT_HEADER + PARTITION * kinds.len()];
        l[0..4].copy_from_slice(&style.to_le_bytes());
        l[4..8].copy_from_slice(&(kinds.len() as u32).to_le_bytes());
        for (i, kind) in kinds.iter().enumerate() {
            let at = LAYOUT_HEADER + i * PARTITION;
            l[at + 16..at + 24].copy_from_slice(&(1u64 << 20).to_le_bytes());
            l[at + 32..at + 48].copy_from_slice(kind);
        }
        l
    }

    #[test]
    fn a_model_is_its_vendor_and_product() {
        assert_eq!(read_model(&descriptor("", "Virtio Block Device")), "Virtio Block Device");
        assert_eq!(read_model(&descriptor("ATA     ", "QEMU HARDDISK   ")), "ATA QEMU HARDDISK");
        assert_eq!(read_model(&descriptor("", "")), "");
        // An offset outside the descriptor, or into its fixed part: none.
        let mut d = descriptor("", "x");
        d[16..20].copy_from_slice(&900u32.to_le_bytes());
        assert_eq!(read_model(&d), "");
        d[16..20].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(read_model(&d), "");
        assert_eq!(read_model(&[]), "");
    }

    #[test]
    fn a_layout_counts_partitions_and_finds_gala() {
        assert_eq!(read_layout(&layout(STYLE_GPT, &[])), (0, false));
        let esp = crate::install::ESP_TYPE;
        assert_eq!(read_layout(&layout(STYLE_GPT, &[esp])), (1, false));
        assert_eq!(read_layout(&layout(STYLE_GPT, &[esp, GALA_C_TYPE])), (2, true));
        // An MBR's entry with those bytes is not gala's.
        assert_eq!(read_layout(&layout(0, &[GALA_C_TYPE])), (1, false));
        // A count past the buffer stops at its end.
        let mut short = layout(STYLE_GPT, &[esp]);
        short[4..8].copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(read_layout(&short), (1, false));
    }

    #[test]
    fn disks_are_listed_with_size_model_and_contents() {
        let mut f = Fake::default();
        f.disks.insert(0, 64 << 30);
        f.disks.insert(1, 512 << 20);
        f.disks.insert(3, 1 << 30);
        f.layouts.insert(0, layout(STYLE_GPT, &[crate::install::ESP_TYPE, GALA_C_TYPE]));
        f.layouts.insert(3, layout(STYLE_GPT, &[[7; 16], [8; 16], [9; 16]]));
        f.descriptors.insert(1, descriptor("", "Virtio Block Device"));
        let disks = list(&mut f).unwrap();
        let lines: Vec<_> = disks.iter().map(Disk::line).collect();
        assert_eq!(
            lines,
            [
                "disk 0: 65536 MiB, gala's C: is on it (not offered: this machine may run from it)",
                "disk 1: 512 MiB, Virtio Block Device, empty",
                "disk 3: 1024 MiB, 3 partitions (erased if chosen)",
            ]
        );
        assert_eq!(disks.iter().map(Disk::offered).collect::<Vec<_>>(), [false, true, true]);
        assert_eq!(
            crate::install::confirm_text(&disks[1]),
            "disk 1 (512 MiB, Virtio Block Device) will be erased, all of it"
        );
        f.denied = true;
        assert_eq!(list(&mut f), Err(ERROR_ACCESS_DENIED));
    }
}
