//! Reading a FAT32 volume, as Microsoft's FAT specification ("FAT:
//! General Overview of On-Disk Format", 1.03) lays it out: the boot
//! sector's BPB, the FAT (the active one, when mirroring is off), and
//! the clusters from cluster 2. Read-only: the EFI system partition gala
//! booted from, whose files the signed manifest lists (ROADMAP MEM step
//! 2; ARCHITECTURE "The boot volume").
//!
//! Everything goes through `read(sector, buf)`, sectors counted from the
//! volume's first and `buf` whole 512-byte sectors, so the reader is the
//! same over a disk (`disk::read` offset by the partition's first LBA)
//! and over an image in a host test. What the volume says is not trusted:
//! the BPB is checked against the specification and the partition's
//! size, every cluster number against the volume's clusters, and a chain
//! cannot run longer than the volume has clusters (a loop in the FAT is
//! an error, not a hang). The files' contents are trusted only through
//! the manifest's hashes, which the caller checks.
//!
//! Names are matched as Windows matches them on FAT: a path part equals
//! an entry's long name (its long-name entries, checksum and order
//! checked) or its 8.3 short name, case-insensitively. Case folding is
//! ASCII's (the boot files' names are ASCII); other UTF-16 units must be
//! equal.

use crate::mm::heap::TryVec;
use alloc::vec::Vec;
use core::fmt;

pub const SECTOR: usize = 512;

/// End-of-chain values start here (the specification: 0x0FFFFFF8 and up).
const END: u32 = 0x0fff_fff8;
const BAD: u32 = 0x0fff_fff7;
const ATTR_DIR: u8 = 0x10;
const ATTR_VOLUME: u8 = 0x08;
const ATTR_LONG: u8 = 0x0f;
/// The longest long name, in UTF-16 units (20 entries of 13).
const LONG_MAX: usize = 255;
/// Bytes read at once while streaming a file or loading a directory.
const CHUNK: usize = 64 * 1024;
/// Directories kept indexed (`Fat32::load`).
const DIRS_KEPT: usize = 4;
/// The largest directory: 65536 entries of 32 bytes (the specification).
const DIR_MAX: u64 = 65_536 * 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error<E> {
    /// The read of a sector failed: the reader's own error.
    Read(E),
    /// The volume is not FAT32 as the specification has it (why).
    NotFat32(&'static str),
    /// No such file or directory.
    NotFound,
    /// A part of the path before the last names a file.
    NotADirectory,
    /// The last part names a directory where a file was asked for.
    IsADirectory,
    /// A cluster chain leads to cluster `.0`, which is free, bad, outside
    /// the volume, or ends before the file's size.
    BadChain(u32),
    /// A chain longer than the volume has clusters (a loop in the FAT).
    Loop,
    NoMemory,
}

impl<E: fmt::Debug> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Read(e) => write!(f, "reading the volume failed ({e:?})"),
            Error::NotFat32(why) => write!(f, "not a FAT32 volume: {why}"),
            Error::NotFound => f.write_str("no such file"),
            Error::NotADirectory => f.write_str("a part of the path is a file"),
            Error::IsADirectory => f.write_str("a directory, not a file"),
            Error::BadChain(c) => write!(f, "its cluster chain is broken at cluster {c}"),
            Error::Loop => f.write_str("its cluster chain loops"),
            Error::NoMemory => f.write_str("out of memory"),
        }
    }
}

/// The volume's layout, from its BPB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    /// Sectors the volume has (BPB_TotSec32).
    pub sectors: u64,
    pub per_cluster: u32,
    /// The first sector of the FAT read (the active one).
    pub fat_start: u64,
    pub fat_sectors: u32,
    /// The first sector of cluster 2.
    pub data_start: u64,
    /// Clusters there are (numbered 2..clusters + 2).
    pub clusters: u32,
    /// The root directory's first cluster.
    pub root: u32,
    /// The reserved sectors before the first FAT, the FATs there are,
    /// the one in use alone when mirroring is off (BPB_ExtFlags), and
    /// FSInfo's sector (a writer's: `fs::fatwrite`).
    pub reserved: u32,
    pub fats: u32,
    pub active: Option<u32>,
    pub fsinfo: u16,
}

/// A file or directory: its first cluster, its size (0 for a directory)
/// and whether it is a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub first: u32,
    pub size: u32,
    pub dir: bool,
}

/// Sectors of a file that follow each other on the volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// The first, counted from the volume's first sector.
    pub sector: u64,
    pub count: u64,
}

/// A mounted volume and how to read its sectors.
pub struct Fat32<R> {
    read: R,
    g: Geometry,
    /// The FAT sector read last (a chain's entries are mostly in one).
    fat: Option<(u64, [u8; SECTOR])>,
    /// The directories read last, indexed, the latest last (a path's
    /// lookup goes through each of its directories; the boot files are
    /// mostly in one, looked up one by one).
    dirs: Vec<Index>,
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// The checksum of an 8.3 name that its long-name entries carry.
pub(super) fn checksum(short: &[u8]) -> u8 {
    short.iter().fold(0u8, |s, &b| ((s & 1) << 7).wrapping_add(s >> 1).wrapping_add(b))
}

/// The long name being collected from the entries before a short entry.
pub(super) struct Long {
    units: [u16; LONG_MAX + 13],
    len: usize,
    /// The ordinal the next entry must have (0: none being collected).
    expect: u8,
    sum: u8,
}

impl Long {
    pub(super) fn new() -> Self {
        Long { units: [0; LONG_MAX + 13], len: 0, expect: 0, sum: 0 }
    }

    /// Forgets the name being collected (an entry that ends it).
    pub(super) fn reset(&mut self) {
        self.expect = 0;
    }

    pub(super) fn take(&mut self, e: &[u8]) {
        let ord = e[0] & 0x3f;
        if e[0] & 0x40 != 0 {
            if ord == 0 || ord as usize * 13 > LONG_MAX + 13 {
                self.expect = 0;
                return;
            }
            self.len = ord as usize * 13;
            self.sum = e[13];
        } else if ord == 0 || ord + 1 != self.expect || e[13] != self.sum {
            self.expect = 0;
            return;
        }
        let at = (ord as usize - 1) * 13;
        for (j, off) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30].iter().enumerate() {
            self.units[at + j] = u16_at(e, *off);
        }
        self.expect = ord;
    }

    /// The long name that belongs to the short entry `short`, if any.
    pub(super) fn name(&self, short: &[u8]) -> Option<&[u16]> {
        if self.expect != 1 || checksum(short) != self.sum {
            return None;
        }
        let units = &self.units[..self.len];
        let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        (end <= LONG_MAX).then_some(&units[..end])
    }
}

/// A directory's names, folded (ASCII upper case), each with its entry:
/// an entry's long name (when it has a valid one) and its short name.
struct Index {
    first: u32,
    /// The names' UTF-16 units, one after another.
    units: Vec<u16>,
    /// Each name: where its units start, how many, and the entry.
    names: Vec<(u32, u16, Entry)>,
}

fn fold(u: u16) -> u16 {
    if (0x61..=0x7a).contains(&u) { u - 0x20 } else { u }
}

impl Index {
    /// Indexes the directory entries in `bytes` (None: out of memory).
    fn of(first: u32, bytes: &[u8]) -> Option<Index> {
        let mut index = Index { first, units: Vec::new(), names: Vec::new() };
        let mut long = Long::new();
        for e in bytes.chunks_exact(32) {
            match e[0] {
                0 => break,
                0xe5 => {
                    long.expect = 0;
                    continue;
                }
                _ => {}
            }
            let attr = e[11];
            if attr & 0x3f == ATTR_LONG {
                long.take(e);
                continue;
            }
            if attr & ATTR_VOLUME == 0 && e[0] != b'.' {
                let first = u32::from(u16_at(e, 20)) << 16 | u32::from(u16_at(e, 26));
                let dir = attr & ATTR_DIR != 0;
                let size = if dir { 0 } else { u32_at(e, 28) };
                let entry = Entry { first, size, dir };
                if let Some(name) = long.name(&e[..11]) {
                    index.add(name.iter().copied(), entry)?;
                }
                index.add(short_units(&e[..11]), entry)?;
            }
            long.expect = 0;
        }
        Some(index)
    }

    fn add(&mut self, name: impl Iterator<Item = u16>, entry: Entry) -> Option<()> {
        let start = self.units.len();
        for u in name {
            self.units.try_push(fold(u)).ok()?;
        }
        let len = u16::try_from(self.units.len() - start).ok()?;
        self.names.try_push((start as u32, len, entry)).ok()
    }

    fn find(&self, part: &str) -> Option<Entry> {
        let mut want = [0u16; LONG_MAX];
        let mut n = 0;
        for u in part.encode_utf16() {
            *want.get_mut(n)? = fold(u);
            n += 1;
        }
        let want = &want[..n];
        self.names.iter().find_map(|&(start, len, entry)| {
            let start = start as usize;
            (len as usize == n && self.units[start..start + n] == *want).then_some(entry)
        })
    }
}

/// The 11-byte short name as "BASE.EXT" (the first byte 0x05 stands for
/// 0xE5), as UTF-16 units (OEM bytes above 0x7F kept as their values).
pub(super) fn short_units(short: &[u8]) -> impl Iterator<Item = u16> + '_ {
    let base = short[..8].iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
    let ext = short[8..11].iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
    let first =
        short[..base].iter().enumerate().map(|(i, &b)| if i == 0 && b == 0x05 { 0xe5 } else { b });
    let dot = (ext > 0).then_some(b'.');
    first.chain(dot).chain(short[8..8 + ext].iter().copied()).map(u16::from)
}

impl<E, R: FnMut(u64, &mut [u8]) -> Result<(), E>> Fat32<R> {
    /// Mounts the volume of `sectors` sectors (the partition's size) that
    /// `read` reads: its BPB checked as the specification describes a
    /// FAT32 one.
    pub fn mount(mut read: R, sectors: u64) -> Result<Self, Error<E>> {
        let mut b = [0u8; SECTOR];
        read(0, &mut b).map_err(Error::Read)?;
        if b[510] != 0x55 || b[511] != 0xaa {
            return Err(Error::NotFat32("no 0x55 0xAA signature in its boot sector"));
        }
        if u16_at(&b, 11) as usize != SECTOR {
            return Err(Error::NotFat32("sectors are not 512 bytes"));
        }
        let per_cluster = u32::from(b[13]);
        if !per_cluster.is_power_of_two() {
            return Err(Error::NotFat32("sectors per cluster is not a power of two"));
        }
        let reserved = u64::from(u16_at(&b, 14));
        let fats = u64::from(b[16]);
        if reserved == 0 || fats == 0 {
            return Err(Error::NotFat32("no reserved sectors or no FAT"));
        }
        if u16_at(&b, 17) != 0 || u16_at(&b, 19) != 0 || u16_at(&b, 22) != 0 {
            return Err(Error::NotFat32("FAT12/16 fields are set"));
        }
        let total = u64::from(u32_at(&b, 32));
        let fat_sectors = u32_at(&b, 36);
        if total == 0 || total > sectors {
            return Err(Error::NotFat32("its size is not within the partition"));
        }
        let data_start = reserved + fats * u64::from(fat_sectors);
        let clusters = total.checked_sub(data_start).map(|d| d / u64::from(per_cluster));
        let clusters = match clusters {
            // The specification's rule: the cluster count alone makes it
            // FAT32 (65525 or more).
            Some(c) if c >= 65_525 && c <= u64::from(END - 2) => c as u32,
            _ => return Err(Error::NotFat32("too few clusters for FAT32")),
        };
        if u64::from(fat_sectors) * (SECTOR as u64 / 4) < u64::from(clusters) + 2 {
            return Err(Error::NotFat32("its FAT is smaller than its clusters"));
        }
        // BPB_ExtFlags: bit 7 set means only the FAT numbered in bits 0-3
        // is active (no mirroring).
        let flags = u16_at(&b, 40);
        let active = if flags & 0x80 != 0 { u64::from(flags & 0x0f) } else { 0 };
        if active >= fats {
            return Err(Error::NotFat32("its active FAT does not exist"));
        }
        let root = u32_at(&b, 44);
        if !(2..clusters + 2).contains(&root) {
            return Err(Error::NotFat32("its root directory's cluster is outside it"));
        }
        let g = Geometry {
            sectors: total,
            per_cluster,
            fat_start: reserved + active * u64::from(fat_sectors),
            fat_sectors,
            data_start,
            clusters,
            root,
            reserved: reserved as u32,
            fats: fats as u32,
            active: (flags & 0x80 != 0).then_some(active as u32),
            fsinfo: u16_at(&b, 48),
        };
        Ok(Fat32 { read, g, fat: None, dirs: Vec::new() })
    }

    pub fn geometry(&self) -> Geometry {
        self.g
    }

    fn valid(&self, c: u32) -> bool {
        (2..self.g.clusters + 2).contains(&c)
    }

    fn first_sector(&self, c: u32) -> u64 {
        self.g.data_start + u64::from(c - 2) * u64::from(self.g.per_cluster)
    }

    /// The cluster after `c` (a valid one), or None at the chain's end.
    fn next(&mut self, c: u32) -> Result<Option<u32>, Error<E>> {
        let at = u64::from(c) * 4;
        let sector = self.g.fat_start + at / SECTOR as u64;
        let off = (at % SECTOR as u64) as usize;
        if self.fat.as_ref().is_none_or(|(s, _)| *s != sector) {
            let mut b = [0u8; SECTOR];
            (self.read)(sector, &mut b).map_err(Error::Read)?;
            self.fat = Some((sector, b));
        }
        let Some((_, b)) = &self.fat else { return Err(Error::BadChain(c)) };
        // The top four bits are reserved (the specification).
        let next = u32_at(b, off) & 0x0fff_ffff;
        if next >= END {
            Ok(None)
        } else if next == BAD || !self.valid(next) {
            Err(Error::BadChain(next))
        } else {
            Ok(Some(next))
        }
    }

    /// The clusters of the chain from `first`, `want` of them (None: to
    /// its end), as runs of sectors.
    fn chain(&mut self, first: u32, want: Option<u32>) -> Result<Vec<Run>, Error<E>> {
        let mut runs: Vec<Run> = Vec::new();
        if want == Some(0) {
            return Ok(runs);
        }
        if !self.valid(first) {
            return Err(Error::BadChain(first));
        }
        let per = u64::from(self.g.per_cluster);
        let mut c = first;
        let mut taken = 0u32;
        loop {
            let sector = self.first_sector(c);
            match runs.last_mut() {
                Some(last) if last.sector + last.count == sector => last.count += per,
                _ => runs.try_push(Run { sector, count: per }).map_err(|_| Error::NoMemory)?,
            }
            taken += 1;
            if want == Some(taken) {
                return Ok(runs);
            }
            if taken > self.g.clusters {
                return Err(Error::Loop);
            }
            match self.next(c)? {
                Some(n) => c = n,
                None if want.is_none() => return Ok(runs),
                None => return Err(Error::BadChain(c)),
            }
        }
    }

    pub fn root(&self) -> Entry {
        Entry { first: self.g.root, size: 0, dir: true }
    }

    /// The directory's entries, read whole (in as few reads as its runs
    /// allow) and indexed, unless they are among those kept: its place
    /// in `dirs`.
    fn load(&mut self, dir: &Entry) -> Result<usize, Error<E>> {
        if let Some(i) = self.dirs.iter().position(|d| d.first == dir.first) {
            return Ok(i);
        }
        if self.dirs.len() >= DIRS_KEPT {
            self.dirs.remove(0);
        }
        let runs = self.chain(dir.first, None)?;
        let sectors: u64 = runs.iter().map(|r| r.count).sum();
        // A FAT directory holds at most 65536 entries (2 MiB).
        if sectors * SECTOR as u64 > DIR_MAX {
            return Err(Error::BadChain(dir.first));
        }
        let mut bytes: Vec<u8> = Vec::new();
        bytes.try_reserve_exact(sectors as usize * SECTOR).map_err(|_| Error::NoMemory)?;
        bytes.resize(sectors as usize * SECTOR, 0);
        let mut at = 0;
        for run in runs {
            let mut s = run.sector;
            let end = run.sector + run.count;
            while s < end {
                let n = (end - s).min((CHUNK / SECTOR) as u64) as usize;
                (self.read)(s, &mut bytes[at..at + n * SECTOR]).map_err(Error::Read)?;
                at += n * SECTOR;
                s += n as u64;
            }
        }
        let index = Index::of(dir.first, &bytes).ok_or(Error::NoMemory)?;
        self.dirs.try_push(index).map_err(|_| Error::NoMemory)?;
        Ok(self.dirs.len() - 1)
    }

    /// The entry named `part` in the directory `dir`.
    fn lookup(&mut self, dir: &Entry, part: &str) -> Result<Entry, Error<E>> {
        let i = self.load(dir)?;
        self.dirs[i].find(part).ok_or(Error::NotFound)
    }

    /// The file or directory at `path` (`/`-separated, a leading `/`
    /// allowed).
    pub fn open(&mut self, path: &str) -> Result<Entry, Error<E>> {
        let mut at = self.root();
        for part in path.split('/').filter(|p| !p.is_empty()) {
            if !at.dir {
                return Err(Error::NotADirectory);
            }
            at = self.lookup(&at, part)?;
        }
        Ok(at)
    }

    /// The file's sectors, as runs: exactly those its size covers.
    pub fn runs(&mut self, file: &Entry) -> Result<Vec<Run>, Error<E>> {
        if file.dir {
            return Err(Error::IsADirectory);
        }
        let sectors = u64::from(file.size).div_ceil(SECTOR as u64);
        let per = u64::from(self.g.per_cluster);
        let clusters = sectors.div_ceil(per) as u32;
        let mut runs = self.chain(file.first, Some(clusters))?;
        // The last cluster is used only as far as the size goes.
        let over = clusters as u64 * per - sectors;
        if let Some(last) = runs.last_mut() {
            last.count -= over;
        }
        Ok(runs)
    }

    /// Reads `out.len()` bytes of the file whose sectors are `runs` (from
    /// `runs`) at byte `offset`: Err(NotFound) past its end.
    pub fn read_at(&mut self, runs: &[Run], offset: u64, out: &mut [u8]) -> Result<(), Error<E>> {
        let end = offset + out.len() as u64;
        let total: u64 = runs.iter().map(|r| r.count).sum();
        if end > total * SECTOR as u64 {
            return Err(Error::NotFound);
        }
        let first = offset / SECTOR as u64;
        let last = end.div_ceil(SECTOR as u64);
        let mut buf: Vec<u8> = Vec::new();
        let bytes = (last - first) as usize * SECTOR;
        buf.try_reserve_exact(bytes).map_err(|_| Error::NoMemory)?;
        buf.resize(bytes, 0);
        // The file's sectors first..last, run by run.
        let (mut at, mut filled) = (0u64, 0usize);
        for run in runs {
            let (lo, hi) = (first.max(at), last.min(at + run.count));
            if lo < hi {
                let n = (hi - lo) as usize * SECTOR;
                (self.read)(run.sector + (lo - at), &mut buf[filled..filled + n])
                    .map_err(Error::Read)?;
                filled += n;
            }
            at += run.count;
        }
        let skip = (offset - first * SECTOR as u64) as usize;
        out.copy_from_slice(&buf[skip..skip + out.len()]);
        Ok(())
    }

    /// Reads the file's bytes in order, a piece at a time, into `out`.
    pub fn stream(&mut self, file: &Entry, mut out: impl FnMut(&[u8])) -> Result<(), Error<E>> {
        let runs = self.runs(file)?;
        let mut buf: Vec<u8> = Vec::new();
        buf.try_reserve_exact(CHUNK).map_err(|_| Error::NoMemory)?;
        buf.resize(CHUNK, 0);
        let mut left = u64::from(file.size);
        for run in runs {
            let mut s = run.sector;
            let end = run.sector + run.count;
            while s < end {
                let n = (end - s).min((CHUNK / SECTOR) as u64);
                let bytes = n as usize * SECTOR;
                (self.read)(s, &mut buf[..bytes]).map_err(Error::Read)?;
                let take = left.min(bytes as u64) as usize;
                out(&buf[..take]);
                left -= take as u64;
                s += n;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setup::fat32::{Volume, write};
    use std::vec;

    const SECTORS: u64 = 70_000;

    fn image(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut img = vec![0u8; SECTORS as usize * SECTOR];
        let v = Volume { sectors: SECTORS, hidden: 2048, id: 0x1234, label: *b"GALA ESP   " };
        write(&v, files, |s, b: &[u8]| -> Result<(), ()> {
            let at = s as usize * SECTOR;
            img[at..at + b.len()].copy_from_slice(b);
            Ok(())
        })
        .unwrap();
        img
    }

    fn reader(img: &[u8]) -> impl FnMut(u64, &mut [u8]) -> Result<(), ()> + '_ {
        move |s, buf| {
            let at = s as usize * SECTOR;
            buf.copy_from_slice(img.get(at..at + buf.len()).ok_or(())?);
            Ok(())
        }
    }

    fn contents(
        fs: &mut Fat32<impl FnMut(u64, &mut [u8]) -> Result<(), ()>>,
        path: &str,
    ) -> Vec<u8> {
        let e = fs.open(path).unwrap();
        let mut got = vec![];
        fs.stream(&e, |b| got.extend_from_slice(b)).unwrap();
        got
    }

    #[test]
    fn reads_files_by_long_and_short_names() {
        let big: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 513) as u8).collect();
        let img = image(&[
            ("EFI/BOOT/BOOTX64.EFI", b"efi"),
            ("boot/kernel", &big),
            ("boot/limine/limine.conf", b"timeout: 0\n"),
            ("boot/A.DLL", b""),
            ("boot/kernel32.dll", b"k32"),
            ("boot/a rather long name of a module.dll", b"long"),
        ]);
        let mut fs = Fat32::mount(reader(&img), SECTORS).unwrap();
        assert!(fs.geometry().clusters >= 65_525);
        assert_eq!(contents(&mut fs, "/boot/kernel"), big);
        assert_eq!(contents(&mut fs, "/EFI/BOOT/BOOTX64.EFI"), b"efi");
        // Case-insensitive, as Windows matches FAT names.
        assert_eq!(contents(&mut fs, "/efi/boot/bootx64.efi"), b"efi");
        assert_eq!(contents(&mut fs, "/BOOT/KERNEL32.DLL"), b"k32");
        assert_eq!(contents(&mut fs, "boot/limine/limine.conf"), b"timeout: 0\n");
        assert_eq!(contents(&mut fs, "/boot/a rather long name of a module.dll"), b"long");
        assert_eq!(contents(&mut fs, "/boot/A.DLL"), b"");
        // The generated short name of a long one is a name too.
        let generated = contents(&mut fs, "/boot/G0000001");
        assert!(generated == big || generated == b"k32" || generated == b"long");
        let k = fs.open("/boot/kernel").unwrap();
        let runs = fs.runs(&k).unwrap();
        assert_eq!(runs.iter().map(|r| r.count).sum::<u64>(), 300_000u64.div_ceil(512));
        assert!(fs.open("/boot").unwrap().dir);
    }

    #[test]
    fn refuses_what_is_not_there() {
        let img = image(&[("boot/kernel", b"k")]);
        let mut fs = Fat32::mount(reader(&img), SECTORS).unwrap();
        assert_eq!(fs.open("/boot/kernel32.dll"), Err(Error::NotFound));
        assert_eq!(fs.open("/nothing/kernel"), Err(Error::NotFound));
        assert_eq!(fs.open("/boot/kernel/x"), Err(Error::NotADirectory));
        let dir = fs.open("/boot").unwrap();
        assert_eq!(fs.runs(&dir), Err(Error::IsADirectory));
        // A prefix of a name is not the name.
        assert_eq!(fs.open("/boot/kern"), Err(Error::NotFound));
    }

    #[test]
    fn refuses_a_volume_that_is_not_fat32() {
        let img = image(&[("boot/kernel", b"k")]);
        assert!(matches!(
            Fat32::mount(reader(&img), SECTORS - 1),
            Err(Error::NotFat32("its size is not within the partition"))
        ));
        let mut bad = img.clone();
        bad[510] = 0;
        assert!(matches!(Fat32::mount(reader(&bad), SECTORS), Err(Error::NotFat32(_))));
        let mut bad = img.clone();
        bad[17] = 1; // root entries: a FAT12/16 field
        assert!(matches!(Fat32::mount(reader(&bad), SECTORS), Err(Error::NotFat32(_))));
        let mut bad = img.clone();
        bad[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(Fat32::mount(reader(&bad), SECTORS), Err(Error::NotFat32(_))));
        let mut short = vec![0u8; SECTOR];
        assert!(matches!(Fat32::mount(reader(&short), 1), Err(Error::NotFat32(_))));
        short.clear();
        assert_eq!(Fat32::mount(reader(&short), 1).err(), Some(Error::Read(())));
    }

    /// The FAT entry of cluster `c` in the first FAT.
    fn fat_entry(img: &mut [u8], c: u32) -> &mut [u8] {
        let reserved = u16_at(img, 14) as usize;
        let at = reserved * SECTOR + c as usize * 4;
        &mut img[at..at + 4]
    }

    #[test]
    fn follows_a_fragmented_chain_and_refuses_broken_ones() {
        // The writer makes contiguous files: fragment one by hand, moving
        // its second cluster to a free one at the end.
        let data: Vec<u8> = (0..3 * 512u32).map(|i| (i % 251) as u8).collect();
        let mut img = image(&[("f.bin", &data)]);
        let fs = Fat32::mount(reader(&img), SECTORS).unwrap();
        let g = fs.geometry();
        drop(fs);
        assert_eq!(g.per_cluster, 1);
        let mut probe = Fat32::mount(reader(&img), SECTORS).unwrap();
        let f = probe.open("f.bin").unwrap();
        drop(probe);
        let (a, b, c) = (f.first, f.first + 1, f.first + 2);
        let moved = g.clusters; // the last cluster, free on a fresh volume
        let sector = |c: u32| (g.data_start + u64::from(c - 2)) as usize * SECTOR;
        let (from, to) = (sector(b), sector(moved));
        let copy = img[from..from + SECTOR].to_vec();
        img[to..to + SECTOR].copy_from_slice(&copy);
        img[from..from + SECTOR].fill(0xee);
        fat_entry(&mut img, a).copy_from_slice(&moved.to_le_bytes());
        fat_entry(&mut img, moved).copy_from_slice(&c.to_le_bytes());
        fat_entry(&mut img, b).copy_from_slice(&0u32.to_le_bytes());
        let mut fs = Fat32::mount(reader(&img), SECTORS).unwrap();
        assert_eq!(contents(&mut fs, "f.bin"), data);
        assert_eq!(fs.runs(&f).unwrap().len(), 3);
        drop(fs);

        // A chain that ends early.
        let mut early = img.clone();
        fat_entry(&mut early, moved).copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
        let mut fs = Fat32::mount(reader(&early), SECTORS).unwrap();
        assert_eq!(fs.runs(&f), Err(Error::BadChain(moved)));
        drop(fs);

        // A chain into a free cluster.
        let mut free = img.clone();
        fat_entry(&mut free, moved).copy_from_slice(&1u32.to_le_bytes());
        let mut fs = Fat32::mount(reader(&free), SECTORS).unwrap();
        assert_eq!(fs.runs(&f), Err(Error::BadChain(1)));
        drop(fs);

        // A directory whose chain loops back on itself.
        let mut looped = img.clone();
        let root = g.root;
        fat_entry(&mut looped, root).copy_from_slice(&root.to_le_bytes());
        let mut fs = Fat32::mount(reader(&looped), SECTORS).unwrap();
        // The directory's chain is walked before its entries are read.
        assert_eq!(fs.open("f.bin"), Err(Error::Loop));
    }

    #[test]
    fn a_long_name_with_a_wrong_checksum_is_not_the_name() {
        let mut img = image(&[("a long name.txt", b"x")]);
        let fs = Fat32::mount(reader(&img), SECTORS).unwrap();
        let root = fs.geometry().data_start as usize * SECTOR;
        drop(fs);
        // The first entry of the root is the long name's (one entry).
        assert_eq!(img[root + 11], ATTR_LONG);
        img[root + 13] ^= 1;
        let mut fs = Fat32::mount(reader(&img), SECTORS).unwrap();
        assert_eq!(fs.open("a long name.txt"), Err(Error::NotFound));
        assert!(fs.open("G0000001").is_ok());
    }

    #[test]
    fn a_directory_is_read_once_for_its_lookups() {
        let files: Vec<(std::string::String, Vec<u8>)> = (0..200)
            .map(|i| (std::format!("boot/module number {i}.dll"), vec![i as u8; 10]))
            .collect();
        let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, d)| (n.as_str(), &d[..])).collect();
        let img = image(&refs);
        let reads = core::cell::Cell::new(0u32);
        let mut inner = reader(&img);
        let counting = |s: u64, b: &mut [u8]| {
            reads.set(reads.get() + 1);
            inner(s, b)
        };
        let mut fs = Fat32::mount(counting, SECTORS).unwrap();
        fs.open("/boot/module number 0.dll").unwrap();
        let first = reads.get();
        for i in 1..200 {
            let e = fs.open(&std::format!("/boot/MODULE NUMBER {i}.DLL")).unwrap();
            assert_eq!(e.size, 10);
        }
        // The root and /boot stay indexed: no read after the first open.
        assert_eq!(reads.get(), first);
    }

    #[test]
    fn reads_at_an_offset_across_runs() {
        let data: Vec<u8> = (0..3 * 512u32).map(|i| (i % 251) as u8).collect();
        let mut img = image(&[("f.bin", &data)]);
        // Fragmented as in the test above: the middle cluster moved.
        let mut probe = Fat32::mount(reader(&img), SECTORS).unwrap();
        let g = probe.geometry();
        let f = probe.open("f.bin").unwrap();
        drop(probe);
        let (a, b, c, moved) = (f.first, f.first + 1, f.first + 2, g.clusters);
        let sector = |c: u32| (g.data_start + u64::from(c - 2)) as usize * SECTOR;
        let copy = img[sector(b)..sector(b) + SECTOR].to_vec();
        img[sector(moved)..sector(moved) + SECTOR].copy_from_slice(&copy);
        fat_entry(&mut img, a).copy_from_slice(&moved.to_le_bytes());
        fat_entry(&mut img, moved).copy_from_slice(&c.to_le_bytes());
        let mut fs = Fat32::mount(reader(&img), SECTORS).unwrap();
        let runs = fs.runs(&f).unwrap();
        for (offset, len) in [(0, 1), (500, 30), (511, 515), (1000, 536), (0, 1536)] {
            let mut out = vec![0u8; len];
            fs.read_at(&runs, offset as u64, &mut out).unwrap();
            assert_eq!(out, data[offset..offset + len], "{len} at {offset}");
        }
        let mut out = [0u8; 2];
        assert_eq!(fs.read_at(&runs, 1535, &mut out), Err(Error::NotFound));
    }
}
