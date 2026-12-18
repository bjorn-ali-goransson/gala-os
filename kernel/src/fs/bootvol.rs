//! The boot volume: the partition the bootloader read the kernel and the
//! boot modules from (on an installed disk, the EFI system partition),
//! found among the disks by the GUIDs Limine gives for the kernel's file
//! (`BootInfo::boot_volume`), mounted read-only (`fs::fat32`), and its
//! files checked against the signed manifest (ROADMAP MEM step 2;
//! ARCHITECTURE "The boot volume").
//!
//! An installed disk's config leaves the boot files to the kernel: its
//! boot table (`TABLE_STRING`) names them, and `add_files` puts them on
//! C: without their bytes, each page read from the volume when used
//! (`read_page`) and checked against its page list before anything sees
//! it. Every outcome is one `boot volume:` line: where it is and what was
//! checked, or why there is none (a CD, the network, an MBR disk, a
//! handover, a partition on no disk, a volume that is not FAT32, a file
//! missing or of another size or hash than the manifest's); and one
//! `boot table:` line, the files served and those refused.

use crate::boot::efi::GuidText;
use crate::boot::{BootInfo, BootVolume};
use crate::disk::{self, DiskError};
use crate::fs::fat32::{self, Entry, Fat32, Run};
use crate::mm::heap::TryVec;
use crate::nt::{gpt, status::NtStatus};
use crate::sync::IrqMutex;
use crate::trust::{self, manifest, pages, sha256::Sha256};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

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

/// The page lists (`manifest::PAGES_PATH`) once read and checked: the
/// file's bytes and where the lists that are not the manifest's start
/// (their files are not read from the volume). None: not read.
struct Kept {
    bytes: Vec<u8>,
    bad: Vec<u64>,
}

static PAGES: IrqMutex<Option<Kept>> = IrqMutex::new(None);

/// Whether `data` is page `n` of the file whose list starts at `at` in
/// the checked page lists (None: the lists were not kept). The lock is
/// taken for the check only: read the page first.
pub fn page_checked(at: u64, n: u64, data: &[u8]) -> Option<bool> {
    PAGES
        .lock()
        .as_ref()
        .map(|k| !k.bad.contains(&at) && pages::page_matches(&k.bytes, at, n, data))
}

/// Whether the list starting at `at` was kept and is the manifest's.
fn list_kept(at: u64) -> bool {
    PAGES.lock().as_ref().is_some_and(|k| !k.bad.contains(&at))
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
    /// This many lists not the manifest's (each named in a warning; the
    /// others kept).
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
    let mut bad: Vec<u64> = Vec::new();
    let mut unrecorded = false;
    let checked = pages::check(m, &bytes, |e, at| {
        warn!(
            "boot volume: {}'s page list in {} (from byte {at}) is NOT the manifest's",
            e.path,
            manifest::PAGES_PATH
        );
        unrecorded |= bad.try_push(at).is_err();
    });
    match checked {
        // A list that could not be noted bad: none is trusted.
        Ok(_) if unrecorded => Lists::Refused(m.len()),
        Ok(files) => {
            let n = bytes.len();
            *PAGES.lock() = Some(Kept { bytes, bad });
            if files == m.len() {
                Lists::Checked { bytes: n, files }
            } else {
                Lists::Refused(m.len() - files)
            }
        }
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
    let lists = at.filter(|&at| list_kept(at));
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

/// The module string of an installed disk's boot table (xtask's
/// `trust::TABLE_STRING`): a line `<module string>\t<path>` for each boot
/// file the config leaves to the kernel, the module string being what a
/// module's would be (the directory on C:).
pub const TABLE_STRING: &str = "boot table";

/// A boot file read from the volume: its sectors (from the volume's
/// first), its size, and where its page list starts in the kept lists
/// (None: an unsigned build, which checks nothing).
struct VolFile {
    runs: Vec<Run>,
    size: u64,
    list: Option<u64>,
    path: &'static str,
}

/// The files served from the volume, by the index C:'s files name them
/// by (`ramfs`'s volume backing). Only grows, at boot.
static FILES: IrqMutex<Vec<VolFile>> = IrqMutex::new(Vec::new());

/// Pages read from the volume, and those refused (a read that failed or
/// a page not its list's).
static READ: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);

/// Why a page could not be read from the volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageError {
    /// No such file or page.
    Missing,
    Read(DiskError),
    /// Its bytes are not its list's: the volume changed, or a disk error
    /// no layer saw.
    NotItsList,
}

impl core::fmt::Display for PageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PageError::Missing => f.write_str("no such page"),
            PageError::Read(e) => write!(f, "the disk failed the read ({e:?})"),
            PageError::NotItsList => f.write_str("its bytes are NOT its page list's"),
        }
    }
}

/// The most runs a page's sectors can be in (a page is 8 sectors).
const PAGE_RUNS: usize = (manifest::PAGE as usize) / disk::SECTOR;

/// Reads page `index` of served file `file` into `out` (zeros past the
/// file's end) and checks it against its page list. No lock is held
/// across the read.
pub fn read_page(
    file: u32,
    index: u64,
    out: &mut [u8; manifest::PAGE as usize],
) -> Result<(), PageError> {
    let at = found().ok_or(PageError::Missing)?;
    // The page's sectors, as up to PAGE_RUNS pieces (from the volume's
    // first sector).
    let mut pieces = [(0u64, 0u64); PAGE_RUNS];
    let (count, len, list) = {
        let files = FILES.lock();
        let f = files.get(file as usize).ok_or(PageError::Missing)?;
        let start = index * manifest::PAGE;
        if start >= f.size {
            return Err(PageError::Missing);
        }
        let len = (f.size - start).min(manifest::PAGE);
        let (first, end) =
            (start / disk::SECTOR as u64, (start + len).div_ceil(disk::SECTOR as u64));
        let (mut n, mut base) = (0, 0u64);
        for run in &f.runs {
            let (lo, hi) = (first.max(base), end.min(base + run.count));
            if lo < hi && n < PAGE_RUNS {
                pieces[n] = (run.sector + (lo - base), hi - lo);
                n += 1;
            }
            base += run.count;
        }
        (n, len as usize, f.list)
    };
    let mut filled = 0;
    for &(sector, sectors) in &pieces[..count] {
        let bytes = sectors as usize * disk::SECTOR;
        reader(at)(sector, &mut out[filled..filled + bytes]).map_err(|e| {
            REFUSED.fetch_add(1, Ordering::Relaxed);
            PageError::Read(e)
        })?;
        filled += bytes;
    }
    if filled < len {
        return Err(PageError::Missing);
    }
    out[len..].fill(0);
    let ok = match list {
        Some(at) => page_checked(at, index, &out[..len]) == Some(true),
        None => trust::KEY.is_none(),
    };
    if !ok {
        REFUSED.fetch_add(1, Ordering::Relaxed);
        return Err(PageError::NotItsList);
    }
    READ.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// The path of served file `file` (for a log line).
pub fn path_of(file: u32) -> &'static str {
    FILES.lock().get(file as usize).map_or("?", |f| f.path)
}

/// Whether any file is served from the volume.
pub fn serving() -> bool {
    !FILES.lock().is_empty()
}

/// One line for the end of a run (`info!("boot volume: {}", Summary)`).
pub struct Summary;

impl core::fmt::Display for Summary {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let read = READ.load(Ordering::Relaxed);
        write!(
            f,
            "{} files served, {read} pages read ({} KiB), {} refused",
            FILES.lock().len(),
            read * manifest::PAGE / 1024,
            REFUSED.load(Ordering::Relaxed)
        )
    }
}

/// Why the boot table's files cannot be served at all.
fn table_refused(lines: usize, why: impl core::fmt::Display) {
    error!(
        "boot table: {lines} boot files NOT on C:: {why}; this disk's config leaves them to the \
         kernel"
    );
}

/// The boot table's text, once `add_files` has read it.
static TABLE: IrqMutex<Option<&'static str>> = IrqMutex::new(None);

/// The boot table's file named `name` (its file name, case ignored, or
/// `<dir>/<file name>`): its file name and its directory on C: (the
/// module string), as a boot module would give them (`run=`).
pub fn table_file(name: &str) -> Option<(&'static str, &'static str)> {
    let text = (*TABLE.lock())?;
    text.lines().filter_map(|l| l.split_once('\t')).find_map(|(dir, path)| {
        let file = path.rsplit('/').next().unwrap_or(path);
        let matches = match name.rsplit_once('/') {
            Some((d, n)) => d.eq_ignore_ascii_case(dir) && n.eq_ignore_ascii_case(file),
            None => name.eq_ignore_ascii_case(file),
        };
        matches.then_some((file, dir))
    })
}

/// Puts the boot table's files (`table`, the module's bytes) on C:, each
/// read from the volume when used: those on the volume at the manifest's
/// size with a page list that is the manifest's (an unsigned build
/// checks nothing). One `boot table:` line says what was served; a file
/// refused has a warning of its own.
pub fn add_files(table: &'static [u8]) {
    let Ok(text) = core::str::from_utf8(table) else {
        return table_refused(0, "the table is not UTF-8");
    };
    let lines = text.lines().filter(|l| !l.is_empty()).count();
    *TABLE.lock() = Some(text);
    let Some(at) = found() else {
        return table_refused(lines, "the boot volume was not found (see the `boot volume:` line)");
    };
    let manifest = trust::manifest();
    if trust::KEY.is_some() && (manifest.is_none() || PAGES.lock().is_none()) {
        return table_refused(
            lines,
            "no verified manifest and page lists to check their pages against",
        );
    }
    let mut fs = match Fat32::mount(reader(at), at.sectors) {
        Ok(fs) => fs,
        Err(e) => return table_refused(lines, e),
    };
    let (mut served, mut bytes, mut refused) = (0usize, 0u64, 0usize);
    for line in text.lines().filter(|l| !l.is_empty()) {
        let Some((dir, path)) = line.split_once('\t') else {
            warn!("boot table: a line without a tab: {line}");
            refused += 1;
            continue;
        };
        match serve(&mut fs, manifest.as_ref(), path) {
            Ok((index, size)) => {
                let name = path.rsplit('/').next().unwrap_or(path);
                match crate::nt::file::add_volume_file(dir, name, index, size) {
                    Ok(()) => {
                        served += 1;
                        bytes += size;
                    }
                    Err(e) => {
                        warn!("boot table: cannot add {path}: {e:?}");
                        refused += 1;
                    }
                }
            }
            Err(why) => {
                warn!("boot table: {path} NOT served: {why}");
                refused += 1;
            }
        }
    }
    let checked = if manifest.is_some() {
        "every page checked against its list when read"
    } else {
        "unchecked (an unsigned build)"
    };
    if refused == 0 {
        info!(
            "boot table: {served} files ({} KiB) on C: read from the boot volume when used, \
             {checked}",
            bytes / 1024
        );
    } else {
        warn!(
            "boot table: {served} files ({} KiB) on C: read from the boot volume when used, \
             {checked}; {refused} of the table's {lines} NOT served",
            bytes / 1024
        );
    }
}

/// Why a table's file is not served.
enum NotServed {
    NotListed,
    Volume(fat32::Error<DiskError>),
    Size { there: u64, listed: u64 },
    BadList,
    NoMemory,
}

impl core::fmt::Display for NotServed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            NotServed::NotListed => f.write_str("not in the manifest"),
            NotServed::Volume(e) => write!(f, "{e}"),
            NotServed::Size { there, listed } => {
                write!(f, "{there} bytes on the volume, the manifest lists {listed}")
            }
            NotServed::BadList => f.write_str("its page list is NOT the manifest's"),
            NotServed::NoMemory => f.write_str("no memory"),
        }
    }
}

/// Registers file `path` of the volume for reading (`FILES`): its index
/// and size.
fn serve<R>(
    fs: &mut Fat32<R>,
    manifest: Option<&manifest::Manifest<'static>>,
    path: &'static str,
) -> Result<(u32, u64), NotServed>
where
    R: FnMut(u64, &mut [u8]) -> Result<(), DiskError>,
{
    let f = fs.open(path).map_err(NotServed::Volume)?;
    if f.dir {
        return Err(NotServed::Volume(fat32::Error::IsADirectory));
    }
    let size = u64::from(f.size);
    let list = match manifest {
        None => None,
        Some(m) => {
            let (e, at) = m
                .page_lists()
                .and_then(|mut l| l.find(|(e, _)| e.path == path))
                .ok_or(NotServed::NotListed)?;
            if e.size != size {
                return Err(NotServed::Size { there: size, listed: e.size });
            }
            if !list_kept(at) {
                return Err(NotServed::BadList);
            }
            Some(at)
        }
    };
    let runs = fs.runs(&f).map_err(NotServed::Volume)?;
    let mut files = FILES.lock();
    let index = u32::try_from(files.len()).map_err(|_| NotServed::NoMemory)?;
    files.try_push(VolFile { runs, size, list, path }).map_err(|_| NotServed::NoMemory)?;
    Ok((index, size))
}
