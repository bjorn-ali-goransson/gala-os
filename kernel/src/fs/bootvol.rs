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
use crate::fs::fatwrite::{self, Stamp, Writer};
use crate::fs::release::{self, Refusal, Step};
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
    // The release directory the boot's files are in (`/gala/<n>`; "" on
    // a CD-made tree or a disk installed before release directories),
    // from the manifest module's path (a handover carries it).
    let prefix = info
        .modules
        .iter()
        .find(|m| m.cmdline == trust::MODULE_STRING)
        .and_then(|m| m.path.strip_suffix(manifest::MANIFEST_PATH))
        .unwrap_or("");
    *PREFIX.lock() = prefix;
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
        let Some(path) = at_prefix(e.path) else { continue };
        match fs.open(path.as_str()) {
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
    let dir = Dir(prefix);
    if ok {
        info!(
            "boot volume: partition {} of disk {} (LBA {}, {} sectors, FAT32 with {} sectors a \
             cluster){dir}: {there} of the manifest's {listed} files there at their sizes, \
             {lists}{checked}",
            at.index, at.disk, at.first, at.sectors, g.per_cluster
        );
    } else {
        warn!(
            "boot volume: partition {} of disk {} (LBA {}, {} sectors, FAT32 with {} sectors a \
             cluster){dir}: {there} of the manifest's {listed} files there at their sizes, \
             {lists}{checked}",
            at.index, at.disk, at.first, at.sectors, g.per_cluster
        );
    }
    // The releases on the volume, and a switch a power cut left half
    // done finished (a boot without a handover: what runs is what the
    // loader booted).
    if info.handover.is_none() {
        releases_at_boot(m.release);
    } else {
        log_releases("after the handover");
    }
}

/// The boot files' directory, for the `boot volume:` line.
struct Dir(&'static str);

impl core::fmt::Display for Dir {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0.is_empty() {
            f.write_str(", its boot files in /boot (no release directory)")
        } else {
            write!(f, ", its boot files in {}", self.0)
        }
    }
}

/// The release directory the boot's files are read from ("" for none).
static PREFIX: IrqMutex<&'static str> = IrqMutex::new("");

/// `path` (a release tree's: `/boot/kernel`) where this boot reads it on
/// the volume.
fn at_prefix(path: &str) -> Option<release::Path> {
    let mut p = release::Path::new();
    (p.push(*PREFIX.lock()) && p.push(path)).then_some(p)
}

/// The release whose directory the boot's files are in (None: they are
/// not in a release directory).
pub fn served_release() -> Option<u64> {
    PREFIX.lock().strip_prefix("/gala/")?.parse().ok()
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
    let Some(path) = at_prefix(manifest::PAGES_PATH) else { return Lists::None };
    let file = match fs.open(path.as_str()) {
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
    let at = at_prefix(path).ok_or(NotServed::NoMemory)?;
    let f = fs.open(at.as_str()).map_err(NotServed::Volume)?;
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

// The releases on the volume (`fs::release`): written beside the one
// that runs, the loader switched to one, the old removed.

/// The volume as `fatwrite` writes it: its sectors on its disk, a barrier
/// the disk's cache flushed.
struct VolIo(Found);

impl fatwrite::Io for VolIo {
    type Error = DiskError;
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), DiskError> {
        reader(self.0)(sector, buf)
    }
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), DiskError> {
        let n = (data.len() / disk::SECTOR) as u64;
        if sector.checked_add(n).is_none_or(|end| end > self.0.sectors) {
            return Err(DiskError::OutOfRange);
        }
        disk::write(self.0.disk, self.0.first + sector, data)
    }
    fn barrier(&mut self) -> Result<(), DiskError> {
        disk::flush(self.0.disk)
    }
}

/// One writer of the volume at a time (an atomic flag, not a lock: the
/// writes wait for the disk, which no IrqMutex may be held across).
static WRITING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Why the volume's releases cannot be changed.
#[derive(Debug, Clone, Copy)]
pub enum NotWritable {
    /// No boot volume (a CD, the network, a handover's predecessor that
    /// had none).
    NoVolume,
    /// The boot files are not in a release directory: a CD-made tree or
    /// a disk installed before them takes the kernel alone.
    NoReleaseDirectory,
    /// Another update writes it now.
    Busy,
}

impl core::fmt::Display for NotWritable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            NotWritable::NoVolume => "this boot has no boot volume (a CD, the network)",
            NotWritable::NoReleaseDirectory => {
                "the boot files are not in a release directory (/gala/<release>: a CD's tree, or \
                 a disk installed before release directories), so only a kernel is taken"
            }
            NotWritable::Busy => "another update is writing the boot volume",
        })
    }
}

/// Why an install, a switch or a clean did not happen.
#[derive(Debug)]
pub enum Fail {
    Not(NotWritable),
    Refused(Refusal<DiskError>),
}

impl From<Refusal<DiskError>> for Fail {
    fn from(r: Refusal<DiskError>) -> Fail {
        Fail::Refused(r)
    }
}

impl From<fatwrite::Error<DiskError>> for Fail {
    fn from(e: fatwrite::Error<DiskError>) -> Fail {
        Fail::Refused(Refusal::Volume(e))
    }
}

impl core::fmt::Display for Fail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Fail::Not(n) => write!(f, "{n}"),
            Fail::Refused(r) => write!(f, "{r}"),
        }
    }
}

/// The writer held: the flag cleared when it goes.
struct Held;

impl Drop for Held {
    fn drop(&mut self) {
        WRITING.store(false, Ordering::Release);
    }
}

/// Runs `f` with the volume's writer (one at a time), where the boot
/// files are in a release directory.
fn with_volume<T>(f: impl FnOnce(&mut Writer, &mut VolIo) -> Result<T, Fail>) -> Result<T, Fail> {
    let at = found().ok_or(Fail::Not(NotWritable::NoVolume))?;
    if served_release().is_none() {
        return Err(Fail::Not(NotWritable::NoReleaseDirectory));
    }
    if WRITING.swap(true, Ordering::Acquire) {
        return Err(Fail::Not(NotWritable::Busy));
    }
    let _held = Held;
    let mut io = VolIo(at);
    let mut w = Writer::open(&mut io, at.sectors)?;
    f(&mut w, &mut io)
}

/// The files' time stamps: now (1980 before the clock is known).
fn stamp() -> Stamp {
    let t = crate::nt::platform::system_time();
    if t == 0 {
        return Stamp::of(1980, 1, 1, 0, 0, 0);
    }
    let c = crate::calendar::Civil::from_filetime(t);
    Stamp::of(c.year, c.month.into(), c.day.into(), c.hour.into(), c.minute.into(), c.second.into())
}

/// The release the loader boots (its first loader directory's config:
/// `EFI/BOOT`'s on UEFI), 0 for none known; the newest release directory
/// beyond it (staged on the disk), 0 for none. Kept from the last look
/// (`survey`).
static INSTALLED: AtomicU64 = AtomicU64::new(0);
static ON_DISK: AtomicU64 = AtomicU64::new(0);

/// Each loader directory with the release it boots, and the release
/// directories (`survey`).
type Surveyed = (Vec<(release::Loader, Option<u64>)>, Vec<u64>);

/// What the volume holds: the release each loader directory boots, the
/// release directories.
fn survey(w: &Writer, io: &mut VolIo) -> Result<Surveyed, Fail> {
    let mut boots: Vec<(release::Loader, Option<u64>)> = Vec::new();
    for l in release::loaders(w, io)? {
        let n = release::booted_by(w, io, &l)?;
        boots.try_push((l, n)).map_err(|_| Fail::Refused(Refusal::NoMemory))?;
    }
    let dirs = release::releases(w, io)?;
    let installed = boots.first().and_then(|(_, n)| *n).unwrap_or(0);
    INSTALLED.store(installed, Ordering::Relaxed);
    let staged = dirs.iter().copied().filter(|&d| d > installed).max().unwrap_or(0);
    ON_DISK.store(staged, Ordering::Relaxed);
    Ok((boots, dirs))
}

/// The release the loader boots (0: unknown, or not in a release
/// directory).
pub fn installed() -> u64 {
    INSTALLED.load(Ordering::Relaxed)
}

/// The newest release directory beyond the installed one (0: none).
pub fn staged_on_disk() -> u64 {
    ON_DISK.load(Ordering::Relaxed)
}

/// The releases on the volume as one line's text.
struct Layout<'a>(&'a [(release::Loader, Option<u64>)], &'a [u64]);

impl core::fmt::Display for Layout<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the loader boots")?;
        for (i, (l, n)) in self.0.iter().enumerate() {
            let sep = if i == 0 { " " } else { ", " };
            match n {
                Some(n) => write!(f, "{sep}release {n} from {}", l.path())?,
                None => write!(f, "{sep}no release directory from {}", l.path())?,
            }
        }
        if self.0.is_empty() {
            f.write_str(" nothing of gala's (no loader directory)")?;
        }
        f.write_str("; release directories:")?;
        for n in self.1 {
            write!(f, " /gala/{n}")?;
        }
        if self.1.is_empty() {
            f.write_str(" none")?;
        }
        Ok(())
    }
}

/// Logs what the volume holds (`releases:` line).
pub fn log_releases(when: &str) {
    let r = with_volume(|w, io| {
        let (boots, dirs) = survey(w, io)?;
        info!(
            "releases: {when}: {}; release {} runs, this boot's files read from {}",
            Layout(&boots, &dirs),
            trust::running().map_or(0, |m| m.release),
            *PREFIX.lock()
        );
        Ok(())
    });
    if let Err(Fail::Refused(e)) = r {
        warn!("releases: {when}: the boot volume cannot be read: {e}");
    }
}

/// At a boot from the volume (no handover): what it holds logged; a
/// switch a power cut left half done finished (each loader directory not
/// yet switched to release `booted`, the one the loader booted, whose new
/// directory beside it boots `booted`); then what no boot needs removed
/// (releases older than `booted` no loader boots, the loaders beside).
fn releases_at_boot(booted: u64) {
    if served_release() != Some(booted) {
        if served_release().is_some() {
            warn!(
                "releases: the boot files are in {} and the manifest is release {booted}'s: \
                 nothing on the volume is changed",
                *PREFIX.lock()
            );
        }
        return;
    }
    let r = with_volume(|w, io| {
        let (boots, dirs) = survey(w, io)?;
        info!("releases: at boot: {}; release {booted} booted", Layout(&boots, &dirs));
        // Loader directories behind: their new one beside them boots the
        // booted release (a switch cut short): switched now.
        let mut behind: Vec<release::Loader> = Vec::new();
        for (l, n) in &boots {
            if *n == Some(booted) {
                continue;
            }
            let parent = w.resolve(io, l.parent)?;
            let beside = match parent {
                Some(p) if p.dir => w.lookup(io, p.first, l.staging().as_str())?,
                _ => None,
            };
            let Some(beside) = beside.filter(|b| b.dir) else {
                warn!(
                    "releases: {} boots release {}, not {booted}, and has no new loader beside \
                     it: left as it is",
                    l.path(),
                    n.unwrap_or(0)
                );
                continue;
            };
            let conf = w.lookup(io, beside.first, release::CONFIG)?;
            let names = match conf {
                Some(c) if !c.dir => release::release_named(&w.read_file(io, c)?),
                _ => None,
            };
            if names == Some(booted) {
                behind.try_push(*l).map_err(|_| Fail::Refused(Refusal::NoMemory))?;
            }
        }
        if !behind.is_empty() {
            release::switch(w, io, &behind, &mut |_| {})?;
            for l in &behind {
                info!(
                    "releases: {} switched to release {booted} (a switch a power cut left half \
                     done)",
                    l.path()
                );
            }
        }
        let (boots, _) = survey(w, io)?;
        if boots.iter().any(|(_, n)| *n != Some(booted)) {
            warn!(
                "releases: not every loader directory boots release {booted}: nothing is removed"
            );
            return Ok(());
        }
        // Kept: the booted release and any newer (staged, waiting for a
        // live handover).
        let mut keep: Vec<u64> = Vec::new();
        for d in &dirs {
            if *d >= booted {
                keep.try_push(*d).map_err(|_| Fail::Refused(Refusal::NoMemory))?;
            }
        }
        let c = release::clean(w, io, &keep, &mut |_| {})?;
        if c.loaders + c.releases > 0 {
            info!(
                "releases: removed {} older release directories and {} old loader directories; \
                 release {booted} is installed",
                c.releases, c.loaders
            );
        }
        survey(w, io)?;
        Ok(())
    });
    match r {
        Ok(()) => {}
        Err(Fail::Not(why)) => info!("releases: at boot: not tidied: {why}"),
        Err(Fail::Refused(e)) => warn!("releases: at boot: {e}; nothing more is changed"),
    }
}

/// Writes file `tree` (a release tree's path) of release `n` into its
/// directory; checked by the caller.
pub fn install(n: u64, tree: &str, data: &[u8]) -> Result<release::Written, Fail> {
    with_volume(|w, io| {
        let r = release::write_file(w, io, n, tree, data, stamp())?;
        ON_DISK.store(ON_DISK.load(Ordering::Relaxed).max(n), Ordering::Relaxed);
        Ok(r)
    })
}

/// What the running release's directory holds at a tree path
/// (`read_served`).
pub enum Served {
    Missing,
    /// A file of another size (not read).
    OtherSize(u64),
    Bytes(Vec<u8>),
}

/// The file at `tree` (a release tree's path: `boot/kernel`) of the
/// release the boot's files are read from, as its directory on the volume
/// holds it, read only if it is `length` bytes (the updater's copy of a
/// file it would otherwise fetch; it checks the bytes against the signed
/// targets).
pub fn read_served(tree: &str, length: u64) -> Result<Served, Fail> {
    let n = served_release().ok_or(Fail::Not(NotWritable::NoReleaseDirectory))?;
    with_volume(|w, io| {
        let p = release::Path::in_release(n, tree).ok_or(Fail::Refused(Refusal::NoMemory))?;
        Ok(match w.resolve(io, p.as_str())? {
            Some(node) if !node.dir && u64::from(node.size) == length => {
                Served::Bytes(w.read_file(io, node)?)
            }
            Some(node) if !node.dir => Served::OtherSize(u64::from(node.size)),
            _ => Served::Missing,
        })
    })
}

/// Removes release `n`'s directory (an install refused). Never the
/// release the boot's files are read from.
pub fn remove_release(n: u64) -> Result<bool, Fail> {
    if served_release() == Some(n) {
        return Ok(false);
    }
    with_volume(|w, io| {
        let Some(root) = w.resolve(io, release::RELEASES)?.filter(|r| r.dir) else {
            return Ok(false);
        };
        let mut name = release::Path::new();
        name.number(n);
        let gone = w.remove(io, root.first, name.as_str())?;
        survey(w, io)?;
        Ok(gone)
    })
}

/// Reads release `m`'s files back from its directory and checks them
/// against its lists (`release::check_release`).
pub fn check(
    m: &manifest::Manifest<'_>,
    bytes: &[u8],
    key: &[u8; 32],
) -> Result<release::Checked, Fail> {
    with_volume(|w, io| Ok(release::check_release(w, io, m, bytes, key)?))
}

/// Switches the loader to release `n` (its new loaders written beside the
/// old ones, then each directory exchanged); `cut` at the steps. The
/// loader directories switched.
pub fn switch_to(n: u64, cut: &mut dyn FnMut(Step)) -> Result<usize, Fail> {
    with_volume(|w, io| {
        let loaders = release::loaders(w, io)?;
        if loaders.is_empty() {
            return Err(Fail::Refused(Refusal::NoLoader));
        }
        release::prepare(w, io, n, &loaders, stamp())?;
        cut(Step::LoadersWritten);
        release::switch(w, io, &loaders, cut)?;
        survey(w, io)?;
        Ok(loaders.len())
    })
}

/// Removes every release directory but `keep`'s and the loaders a switch
/// left beside; `cut` at the step.
pub fn clean(keep: &[u64], cut: &mut dyn FnMut(Step)) -> Result<release::Cleaned, Fail> {
    with_volume(|w, io| {
        let c = release::clean(w, io, keep, cut)?;
        survey(w, io)?;
        Ok(c)
    })
}

/// `failpoint=power_cut:nth:<step>` (the update's steps, `Step`): the
/// machine stops here as if its power went, nothing pending written (C:'s
/// write-back neither).
pub fn power_cut(step: Step) {
    if !crate::failpoint::hit_at(crate::failpoint::Point::PowerCut, step.number()) {
        return;
    }
    warn!(
        "power cut: step {} ({}): the machine stops here as if its power went, nothing pending \
         written",
        step.number(),
        step.text()
    );
    crate::arch::qemu::exit(crate::arch::qemu::QemuExitCode::Failure)
}
