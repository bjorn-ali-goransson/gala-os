//! The boot volume: the partition the bootloader read the kernel and the
//! boot modules from (on an installed disk, the EFI system partition),
//! found among the disks by the GUIDs Limine gives for the kernel's file
//! (`BootInfo::boot_volume`), mounted read-only (`fs::fat32`), and its
//! files checked against the signed manifest (ROADMAP MEM step 2;
//! ARCHITECTURE "The boot volume").
//!
//! What it finds is kept (`found`) for the boot files to be read from the
//! disk when used rather than preloaded (MEM step 2's next part). Every
//! outcome is one `boot volume:` line: where it is and what was checked,
//! or why there is none (a CD, the network, an MBR disk, a handover, a
//! partition on no disk, a volume that is not FAT32, a file missing or of
//! another size or hash than the manifest's).

use crate::boot::efi::GuidText;
use crate::boot::{BootInfo, BootVolume};
use crate::disk::{self, DiskError};
use crate::fs::fat32::{self, Entry, Fat32};
use crate::nt::{gpt, status::NtStatus};
use crate::sync::IrqMutex;
use crate::trust::{self, sha256::Sha256};

/// The largest file read back whole at boot to check its hash (the one
/// read is the largest listed file up to this size).
const READ_BACK_MAX: u64 = 64 << 10;

/// The boot volume found: the disk, the partition's first sector on it,
/// its size in sectors and its 1-based index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub disk: usize,
    pub first: u64,
    pub sectors: u64,
    pub index: u32,
}

static FOUND: IrqMutex<Option<Found>> = IrqMutex::new(None);

/// The boot volume, once `find` has found it.
pub fn found() -> Option<Found> {
    *FOUND.lock()
}

/// Reads sectors of the volume `at` (counted from its first sector).
pub fn reader(at: Found) -> impl FnMut(u64, &mut [u8]) -> Result<(), DiskError> {
    move |s, buf| {
        let n = (buf.len() / disk::SECTOR) as u64;
        if s.checked_add(n).is_none_or(|end| end > at.sectors) {
            return Err(DiskError::OutOfRange);
        }
        disk::read(at.disk, at.first + s, buf)
    }
}

/// Finds the boot volume, mounts it and checks its files against the
/// manifest (once, after `trust::boot`).
pub fn find(info: &BootInfo) {
    let (disk_id, part_id, index) = match info.boot_volume {
        Some(BootVolume::Gpt { disk, partition, index }) => (disk, partition, index),
        Some(BootVolume::Optical) => return stays("a CD or DVD, which gala does not read"),
        Some(BootVolume::Network) => return stays("the network"),
        Some(BootVolume::Mbr { .. }) => return stays("a partition of an MBR disk, not read yet"),
        None if info.handover.is_some() => return stays("not known after a handover"),
        None => return stays("not described by the bootloader"),
    };
    let Some(at) = locate(&disk_id, &part_id, index) else { return };
    *FOUND.lock() = Some(at);
    let mut fs = match Fat32::mount(reader(at), at.sectors) {
        Ok(fs) => fs,
        Err(e) => {
            warn!(
                "boot volume: partition {} of disk {} (LBA {}): {e}; the boot files stay in \
                 memory as loaded",
                at.index, at.disk, at.first
            );
            return;
        }
    };
    let g = fs.geometry();
    let Some(m) = trust::manifest() else {
        info!(
            "boot volume: partition {} of disk {} (LBA {}, {} sectors, FAT32 with {} sectors a \
             cluster); no verified manifest to check its files against",
            at.index, at.disk, at.first, at.sectors, g.per_cluster
        );
        return;
    };
    // Every listed file there, at its size.
    let (mut there, mut listed) = (0usize, 0usize);
    let mut read_back: Option<(&str, u64, [u8; 32], Entry)> = None;
    for e in m.entries() {
        listed += 1;
        match fs.open(e.path) {
            Ok(f) if !f.dir && u64::from(f.size) == e.size => {
                there += 1;
                if e.size <= READ_BACK_MAX && read_back.is_none_or(|(_, size, ..)| e.size > size) {
                    read_back = Some((e.path, e.size, e.sha256, f));
                }
            }
            Ok(f) => warn!(
                "boot volume: {} is {} there, the manifest lists {} bytes",
                e.path,
                if f.dir { "a directory" } else { "of another size" },
                e.size
            ),
            Err(err) => warn!("boot volume: {}: {err}", e.path),
        }
    }
    // One file read back whole and hashed: the reader's path from the
    // directory to the bytes, checked end to end.
    let back = read_back.map(|(path, size, want, f)| {
        let mut h = Sha256::new();
        let result = fs.stream(&f, |b| h.update(b)).map(|()| h.finish() == want);
        (path, size, result)
    });
    let ok = there == listed && back.as_ref().is_none_or(|(.., r)| *r == Ok(true));
    let checked = Checked(back);
    if ok {
        info!(
            "boot volume: partition {} of disk {} (LBA {}, {} sectors, FAT32 with {} sectors a \
             cluster): {there} of the manifest's {listed} files there at their sizes{checked}",
            at.index, at.disk, at.first, at.sectors, g.per_cluster
        );
    } else {
        warn!(
            "boot volume: partition {} of disk {} (LBA {}, {} sectors, FAT32 with {} sectors a \
             cluster): {there} of the manifest's {listed} files there at their sizes{checked}",
            at.index, at.disk, at.first, at.sectors, g.per_cluster
        );
    }
}

/// Whether a file read back matched its hash (Ok(false): it did not).
type ReadBack = Result<bool, fat32::Error<DiskError>>;

/// The file read back, for the log line.
struct Checked<'a>(Option<(&'a str, u64, ReadBack)>);

impl core::fmt::Display for Checked<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.0 {
            None => Ok(()),
            Some((path, size, Ok(true))) => {
                write!(f, "; {path} ({size} bytes) read back, its SHA-256 matches")
            }
            Some((path, size, Ok(false))) => {
                write!(f, "; {path} ({size} bytes) read back, its SHA-256 is NOT the manifest's")
            }
            Some((path, size, Err(e))) => {
                write!(f, "; {path} ({size} bytes) could not be read back: {e}")
            }
        }
    }
}

fn stays(what: &str) {
    info!("boot volume: {what}; the boot files stay in memory as loaded");
}

/// The disk and partition whose GUIDs are `disk_id` and `part_id`.
fn locate(disk_id: &[u8; 16], part_id: &[u8; 16], index: u32) -> Option<Found> {
    for n in 0..disk::count() {
        let sectors = disk::sectors(n);
        let read = |lba: u64, buf: &mut [u8]| {
            disk::read(n, lba, buf).map_err(|_| NtStatus::IO_DEVICE_ERROR)
        };
        let gpt = match gpt::read(sectors, read) {
            Ok(Some(g)) => g,
            Ok(None) => continue,
            Err(e) => {
                warn!("boot volume: disk {n}'s partition table could not be read ({e:?})");
                continue;
            }
        };
        if gpt.disk_id != *disk_id {
            continue;
        }
        // The GUID decides; the index is the bootloader's, for the log.
        let Some(p) = gpt.partitions.iter().find(|p| p.id == *part_id) else { continue };
        return Some(Found { disk: n, first: p.first, sectors: p.last - p.first + 1, index });
    }
    warn!(
        "boot volume: partition {} of disk {} is on none of the {} disks; the boot files stay in \
         memory as loaded",
        GuidText(part_id),
        GuidText(disk_id),
        disk::count()
    );
    None
}
