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
use crate::trust::{self, manifest, pages, sha256::Sha256};
use alloc::vec::Vec;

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
    // The page lists, read whole and checked against the manifest; kept
    // for checking every page read from the volume.
    let lists = load_page_lists(&mut fs, &m);
    // One file read back page by page, each page and the whole checked:
    // the reader's path from the directory to the bytes, end to end.
    let back = read_back.map(|(path, size, want, f)| {
        let at = m.page_lists().and_then(|mut l| l.find(|(e, _)| e.path == path)).map(|(_, at)| at);
        (path, size, read_back_file(&mut fs, &f, want, at))
    });
    let ok = there == listed
        && matches!(lists, Lists::Checked { .. })
        && back.as_ref().is_none_or(|(.., r)| matches!(r, ReadBack::Matches { .. }));
    let checked = Checked(back);
    if ok {
        info!(
            "boot volume: partition {} of disk {} (LBA {}, {} sectors, FAT32 with {} sectors a \
             cluster): {there} of the manifest's {listed} files there at their sizes, \
             {lists}{checked}",
            at.index, at.disk, at.first, at.sectors, g.per_cluster
        );
    } else {
        warn!(
            "boot volume: partition {} of disk {} (LBA {}, {} sectors, FAT32 with {} sectors a \
             cluster): {there} of the manifest's {listed} files there at their sizes, \
             {lists}{checked}",
            at.index, at.disk, at.first, at.sectors, g.per_cluster
        );
    }
}

/// The page lists (`manifest::PAGES_PATH`) once checked, all of them the
/// manifest's (None: not read, or one is not).
static PAGES: IrqMutex<Option<Vec<u8>>> = IrqMutex::new(None);

/// Whether `data` is page `n` of the file whose list starts at `at` in
/// the checked page lists (None: the lists were not kept). The lock is
/// taken for the check only: read the page first.
pub fn page_checked(at: u64, n: u64, data: &[u8]) -> Option<bool> {
    PAGES.lock().as_ref().map(|bytes| pages::page_matches(bytes, at, n, data))
}

/// What became of the page lists.
enum Lists {
    /// Every list the manifest's: kept (`PAGES`), this many bytes.
    Checked { bytes: usize, files: usize },
    /// A version 1 manifest has none.
    None,
    /// The file could not be read.
    Unread(fat32::Error<DiskError>),
    /// Not as long as the manifest's lists.
    Length { expected: u64, found: u64 },
    /// This many lists not the manifest's (each named in a warning).
    Refused(usize),
}

impl core::fmt::Display for Lists {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let path = manifest::PAGES_PATH;
        match self {
            Lists::Checked { bytes, files } => {
                write!(f, "their {files} page lists checked ({} KiB of {path})", bytes >> 10)
            }
            Lists::None => f.write_str("no page lists (a version 1 manifest)"),
            Lists::Unread(e) => write!(f, "their page lists NOT read ({path}: {e})"),
            Lists::Length { expected, found } => write!(
                f,
                "their page lists NOT used ({path} is {found} bytes, the manifest's lists \
                 {expected})"
            ),
            Lists::Refused(n) => write!(f, "{n} of their page lists NOT the manifest's"),
        }
    }
}

/// Reads the page lists whole and checks each against the manifest,
/// keeping them when all match.
fn load_page_lists<R>(fs: &mut Fat32<R>, m: &manifest::Manifest<'_>) -> Lists
where
    R: FnMut(u64, &mut [u8]) -> Result<(), DiskError>,
{
    if m.page_lists().is_none() {
        return Lists::None;
    }
    let file = match fs.open(manifest::PAGES_PATH) {
        Ok(f) if !f.dir => f,
        Ok(_) => return Lists::Unread(fat32::Error::IsADirectory),
        Err(e) => return Lists::Unread(e),
    };
    let mut bytes: Vec<u8> = Vec::new();
    if bytes.try_reserve_exact(file.size as usize).is_err() {
        return Lists::Unread(fat32::Error::NoMemory);
    }
    bytes.resize(file.size as usize, 0);
    if let Err(e) = fs.runs(&file).and_then(|runs| fs.read_at(&runs, 0, &mut bytes)) {
        return Lists::Unread(e);
    }
    let checked = pages::check(m, &bytes, |e, at| {
        warn!(
            "boot volume: {}'s page list in {} (from byte {at}) is NOT the manifest's",
            e.path,
            manifest::PAGES_PATH
        );
    });
    match checked {
        Ok(files) if files == m.len() => {
            let n = bytes.len();
            *PAGES.lock() = Some(bytes);
            Lists::Checked { bytes: n, files }
        }
        Ok(files) => Lists::Refused(m.len() - files),
        Err(pages::PagesError::NoPageLists) => Lists::None,
        Err(pages::PagesError::Length { expected, found }) => Lists::Length { expected, found },
    }
}

/// Reads the file back a page at a time, each page checked against its
/// list (when the lists were kept and `at` is where its list starts) and
/// the whole against `want`.
fn read_back_file<R>(fs: &mut Fat32<R>, f: &Entry, want: [u8; 32], at: Option<u64>) -> ReadBack
where
    R: FnMut(u64, &mut [u8]) -> Result<(), DiskError>,
{
    let runs = match fs.runs(f) {
        Ok(r) => r,
        Err(e) => return ReadBack::Failed(e),
    };
    // Checked under the lock for each page, never held across a read
    // (a disk read waits).
    let lists = at.filter(|_| PAGES.lock().is_some());
    let mut whole = Sha256::new();
    let mut page = [0u8; manifest::PAGE as usize];
    let size = u64::from(f.size);
    let count = size.div_ceil(manifest::PAGE);
    for n in 0..count {
        let len = (size - n * manifest::PAGE).min(manifest::PAGE) as usize;
        if let Err(e) = fs.read_at(&runs, n * manifest::PAGE, &mut page[..len]) {
            return ReadBack::Failed(e);
        }
        if let Some(at) = lists
            && page_checked(at, n, &page[..len]) != Some(true)
        {
            return ReadBack::PageDiffers(n);
        }
        whole.update(&page[..len]);
    }
    if whole.finish() != want {
        return ReadBack::WholeDiffers;
    }
    ReadBack::Matches { pages: lists.map(|_| count) }
}

/// How a file read back compared with the manifest.
enum ReadBack {
    /// Its SHA-256 matches, and its pages (how many were checked against
    /// their list; None without the lists).
    Matches {
        pages: Option<u64>,
    },
    /// Page n is not its list's.
    PageDiffers(u64),
    /// Its pages are their lists', the whole not the manifest's SHA-256.
    WholeDiffers,
    Failed(fat32::Error<DiskError>),
}

/// The file read back, for the log line.
struct Checked<'a>(Option<(&'a str, u64, ReadBack)>);

impl core::fmt::Display for Checked<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Some((path, size, back)) = &self.0 else { return Ok(()) };
        write!(f, "; {path} ({size} bytes) read back")?;
        match back {
            ReadBack::Matches { pages: Some(n) } => {
                write!(f, ", its {n} pages and its SHA-256 match")
            }
            ReadBack::Matches { pages: None } => f.write_str(", its SHA-256 matches"),
            ReadBack::PageDiffers(n) => write!(f, ": its page {n} is NOT its list's"),
            ReadBack::WholeDiffers => f.write_str(": its SHA-256 is NOT the manifest's"),
            ReadBack::Failed(e) => write!(f, ": {e}"),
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
