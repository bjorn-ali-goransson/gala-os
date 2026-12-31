//! Writing files into a FAT32 volume that is already there, from
//! Microsoft's FAT specification ("FAT: General Overview of On-Disk
//! Format", 1.03): the hardware report's partition on the USB stick gala
//! booted from (ARCHITECTURE "The hardware report"). The volume is the
//! one `fs::fat32` mounts (its BPB checked the same way); this adds what
//! a writer needs: the FAT held whole, directories read with where each
//! entry sits, clusters handed out, and entries written.
//!
//! Also the boot volume's releases (`fs::release`, ARCHITECTURE "The
//! boot volume"): a release's files written into directories of their
//! own beside the running one's, and the loader's directory switched to
//! the new release's in one sector's write.
//!
//! What it does: directories made where they are not there (`directory`,
//! `directory_in`, `directories`); a file in one written whole (`put`):
//! made if it is not there, else its bytes replaced; a file or a
//! directory tree removed (`remove`); a directory made with its entry
//! beside another's (`directory_beside`) and the two exchanged in one
//! write (`swap`). Nothing else on the volume is changed or moved.
//!
//! The writes come in an order that keeps the volume readable at every
//! point, so a machine that stops in the middle (the reason the report
//! is written in stages) leaves the old file or the new one, never a
//! file naming clusters that were not written:
//! - a new file or directory: its clusters first, then the FAT (each
//!   copy) linking them, then the directory's sectors, the sector with
//!   the short entry last (the long-name entries before it, a cluster
//!   added to a full directory linked in the FAT before);
//! - a file replaced (copy-on-write): the new clusters, the FAT linking
//!   them, the one sector holding the file's short entry (its first
//!   cluster and size: a single sector, so it switches whole), then the
//!   FAT with the old chain freed;
//! - a removal: the entry marked deleted (its short entry's sector
//!   first), then its clusters freed;
//! - a swap: one sector holding both short entries.
//!
//! Where a later write must not reach the medium before an earlier one
//! (an entry naming new clusters, a switch, freed clusters), the writer
//! asks for a `barrier` (the disk's cache flush): QEMU's disk and a disk
//! without a volatile cache keep writes in order anyway, a real disk's
//! cache does not.
//!
//! Cut short, a write leaves at worst clusters marked used that no entry
//! names (what a volume check reclaims). FSInfo's free count and hint
//! are set to "unknown" (0xFFFFFFFF) at the first write, which the
//! specification allows and which no later write can make wrong.
//!
//! Every allocation is fallible. Limits: FAT32 only, 512-byte sectors,
//! files under 4 GiB, ASCII names compared without regard to case.

use super::fat32::{self, Fat32, Long, SECTOR, checksum, short_units};
use crate::mm::heap::TryVec;
use alloc::vec::Vec;
use core::fmt;

const MASK: u32 = 0x0fff_ffff;
const EOC: u32 = 0x0fff_ffff;
const SLOT: usize = 32;
const ATTR_DIR: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_VOLUME: u8 = 0x08;
const ATTR_LONG: u8 = 0x0f;
const LONG_OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
/// The longest name `put` and `directory` take, in UTF-16 units.
const NAME_MAX: usize = 255;
/// Bytes written at once.
const CHUNK: usize = 32 * 1024;

/// The volume's sectors, counted from its first.
pub trait Io {
    type Error;
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), Self::Error>;
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), Self::Error>;
    /// Every write before it reaches the medium before any write after
    /// it (a disk's cache flush). The writer calls it where its order
    /// matters: before the write that makes earlier ones reachable (an
    /// entry naming new clusters, a switch). A medium with no write
    /// cache of its own needs nothing.
    fn barrier(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error<E> {
    Read(E),
    Write(E),
    /// Not a FAT32 volume, or one whose structures do not check out.
    Volume(&'static str),
    /// The two entries `swap` exchanges are not in one sector, or the
    /// sector `directory_beside` must put an entry in has no free slot:
    /// the change could not be one write.
    NotOneSector,
    /// Too few free clusters: those free and those needed.
    Full {
        free: u32,
        need: u32,
    },
    /// A name that is empty, too long or has a character FAT forbids, or
    /// one that is a directory where a file was asked for (or the other
    /// way round).
    Name,
    NoMemory,
}

impl<E: fmt::Debug> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Read(e) => write!(f, "a read failed ({e:?})"),
            Error::Write(e) => write!(f, "a write failed ({e:?})"),
            Error::Volume(why) => write!(f, "the volume: {why}"),
            Error::Full { free, need } => {
                write!(f, "the volume is full ({free} clusters free, {need} needed)")
            }
            Error::Name => f.write_str("a name FAT cannot hold, or a file where a directory is"),
            Error::NotOneSector => {
                f.write_str("the entries are not in one sector of their directory (no free slot)")
            }
            Error::NoMemory => f.write_str("out of memory"),
        }
    }
}

impl<E> From<fat32::Error<E>> for Error<E> {
    fn from(e: fat32::Error<E>) -> Self {
        match e {
            fat32::Error::Read(e) => Error::Read(e),
            fat32::Error::NotFat32(why) => Error::Volume(why),
            fat32::Error::NoMemory => Error::NoMemory,
            fat32::Error::Loop => Error::Volume("a cluster chain loops"),
            _ => Error::Volume("a broken directory or chain"),
        }
    }
}

/// A directory entry's date and time as FAT stores them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stamp {
    pub date: u16,
    pub time: u16,
}

impl Stamp {
    /// From a calendar time (years 1980 to 2107; others clamp).
    pub fn of(year: u32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Stamp {
        let y = year.clamp(1980, 2107) - 1980;
        Stamp {
            date: (y << 9 | month.clamp(1, 12) << 5 | day.clamp(1, 31)) as u16,
            time: (hour.min(23) << 11 | minute.min(59) << 5 | (second.min(59) / 2)) as u16,
        }
    }
}

/// A directory's entry as `scan` finds it.
#[derive(Debug, Clone, Copy)]
struct Found {
    /// The slot of its short entry.
    slot: usize,
    short: [u8; 11],
    attr: u8,
    first: u32,
    size: u32,
}

/// A file or directory as `lookup` finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node {
    /// Its first cluster (0: an empty file).
    pub first: u32,
    pub dir: bool,
    pub size: u32,
}

/// A directory read whole: its chain and bytes.
struct Dir {
    chain: Vec<u32>,
    bytes: Vec<u8>,
}

/// A volume open for writing: its layout and its FAT.
pub struct Writer {
    g: fat32::Geometry,
    /// The FAT's entries as on disk (the high four bits kept).
    fat: Vec<u32>,
    /// FAT sectors changed and not yet written.
    dirty: Vec<u32>,
    /// FSInfo set to "unknown" already.
    fsinfo_done: bool,
    /// Where the search for a free cluster starts.
    hint: u32,
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn fold(u: u16) -> u16 {
    if (0x61..=0x7a).contains(&u) { u - 0x20 } else { u }
}

/// A name FAT can hold: 1 to 255 units, none of the characters the
/// specification forbids, not only dots and spaces.
fn valid(name: &str) -> bool {
    let n = name.encode_utf16().count();
    (1..=NAME_MAX).contains(&n)
        && !name.chars().any(|c| (c as u32) < 0x20 || "\"*/:<>?\\|".contains(c))
        && !name.chars().all(|c| c == '.' || c == ' ')
}

/// `name` as its own upper-case 8.3 short name, if it is one.
fn short_of(name: &str) -> Option<[u8; 11]> {
    let ok =
        |c: u8| c.is_ascii_uppercase() || c.is_ascii_digit() || b"!#$%&'()-@^_`{}~".contains(&c);
    let (base, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    if base.is_empty()
        || base.len() > 8
        || ext.len() > 3
        || !base.bytes().chain(ext.bytes()).all(ok)
    {
        return None;
    }
    let mut s = [b' '; 11];
    s[..base.len()].copy_from_slice(base.as_bytes());
    s[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
    Some(s)
}

/// The short name Windows would make for a long one (its numeric tail
/// `~n` chosen by the caller): up to six of its characters that a short
/// name may hold, upper case, then `~n`, and its extension's first three.
fn short_for(name: &str, n: u32) -> [u8; 11] {
    let ok = |c: u8| c.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~".contains(&c);
    let (base, ext) = match name.rsplit_once('.') {
        Some((b, e)) if !b.is_empty() => (b, e),
        _ => (name, ""),
    };
    let mut s = [b' '; 11];
    let mut tail = [0u8; 10];
    let mut t = tail.len();
    let mut v = n;
    loop {
        t -= 1;
        tail[t] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    t -= 1;
    tail[t] = b'~';
    let tail = &tail[t..];
    let room = 8 - tail.len();
    let mut i = 0;
    for c in base.bytes().filter(|&c| ok(c)).take(room) {
        s[i] = c.to_ascii_uppercase();
        i += 1;
    }
    if i == 0 {
        s[0] = b'_';
        i = 1;
    }
    s[i..i + tail.len()].copy_from_slice(tail);
    for (k, c) in ext.bytes().filter(|&c| ok(c)).take(3).enumerate() {
        s[8 + k] = c.to_ascii_uppercase();
    }
    s
}

/// Whether the long name (units) or the short name of an entry is `name`.
fn names_match(long: Option<&[u16]>, short: &[u8], name: &str) -> bool {
    let eq = |units: &mut dyn Iterator<Item = u16>| {
        let mut want = name.encode_utf16().map(fold);
        loop {
            match (units.next(), want.next()) {
                (None, None) => return true,
                (Some(a), Some(b)) if fold(a) == b => {}
                _ => return false,
            }
        }
    };
    long.is_some_and(|l| eq(&mut l.iter().copied())) || eq(&mut short_units(short))
}

/// Every entry of the directory `bytes` (deleted ones and volume labels
/// left out), each with the long name that goes with it: `f` is called
/// with each and stops the walk by returning true. The slot of the end
/// marker (or the slot count).
fn scan(bytes: &[u8], mut f: impl FnMut(&Found, Option<&[u16]>) -> bool) -> usize {
    let mut long = Long::new();
    for (i, e) in bytes.chunks_exact(SLOT).enumerate() {
        match e[0] {
            0 => return i,
            0xe5 => {
                long.reset();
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
            let mut short = [0u8; 11];
            short.copy_from_slice(&e[..11]);
            let name = long.name(&short);
            let found = Found {
                slot: i,
                short,
                attr,
                first: u32::from(u16_at(e, 20)) << 16 | u32::from(u16_at(e, 26)),
                size: u32_at(e, 28),
            };
            if f(&found, name) {
                return bytes.len() / SLOT;
            }
        }
        long.reset();
    }
    bytes.len() / SLOT
}

impl Writer {
    /// Opens the volume of `sectors` sectors (its partition's size):
    /// mounted as `fs::fat32` mounts it, its BPB checked the same way,
    /// then its FAT read whole.
    pub fn open<I: Io>(io: &mut I, sectors: u64) -> Result<Writer, Error<I::Error>> {
        let g = Fat32::mount(|s: u64, b: &mut [u8]| io.read(s, b), sectors)?.geometry();
        let n = g.clusters as usize + 2;
        let mut fat: Vec<u32> = Vec::new();
        fat.try_reserve_exact(n).map_err(|_| Error::NoMemory)?;
        let mut chunk = [0u8; 8 * SECTOR];
        let mut sector = 0u64;
        while fat.len() < n {
            let count = (u64::from(g.fat_sectors) - sector).min(8) as usize;
            if count == 0 {
                return Err(Error::Volume("its FAT is smaller than its clusters"));
            }
            let buf = &mut chunk[..count * SECTOR];
            io.read(g.fat_start + sector, buf).map_err(Error::Read)?;
            for e in buf.chunks_exact(4) {
                if fat.len() < n {
                    fat.try_push(u32_at(e, 0)).map_err(|_| Error::NoMemory)?;
                }
            }
            sector += count as u64;
        }
        Ok(Writer { g, fat, dirty: Vec::new(), fsinfo_done: false, hint: 2 })
    }

    pub fn geometry(&self) -> fat32::Geometry {
        self.g
    }

    fn cluster_bytes(&self) -> usize {
        self.g.per_cluster as usize * SECTOR
    }

    fn sector_of(&self, c: u32) -> u64 {
        self.g.data_start + u64::from(c - 2) * u64::from(self.g.per_cluster)
    }

    fn valid_cluster(&self, c: u32) -> bool {
        (2..self.g.clusters + 2).contains(&c)
    }

    fn next(&self, c: u32) -> u32 {
        self.fat.get(c as usize).map_or(EOC, |e| e & MASK)
    }

    /// The free clusters.
    pub fn free(&self) -> u32 {
        self.fat[2..].iter().filter(|&&e| e & MASK == 0).count() as u32
    }

    fn set<E>(&mut self, c: u32, value: u32) -> Result<(), Error<E>> {
        let Some(e) = self.fat.get_mut(c as usize) else {
            return Err(Error::Volume("a cluster outside the volume"));
        };
        *e = *e & !MASK | value & MASK;
        let sector = c / (SECTOR as u32 / 4);
        if !self.dirty.contains(&sector) {
            self.dirty.try_push(sector).map_err(|_| Error::NoMemory)?;
        }
        Ok(())
    }

    /// The chain from `first` (none for cluster 0), checked: every
    /// cluster in the volume and in use, no loop.
    fn chain<E>(&self, first: u32) -> Result<Vec<u32>, Error<E>> {
        let mut chain: Vec<u32> = Vec::new();
        if first == 0 {
            return Ok(chain);
        }
        let mut c = first;
        loop {
            if !self.valid_cluster(c) {
                return Err(Error::Volume("a chain leads outside the volume or to a free cluster"));
            }
            if chain.len() > self.g.clusters as usize {
                return Err(Error::Volume("a cluster chain loops"));
            }
            chain.try_push(c).map_err(|_| Error::NoMemory)?;
            match self.next(c) {
                n if n >= 0x0fff_fff8 => return Ok(chain),
                0 | 1 | 0x0fff_fff7 => {
                    return Err(Error::Volume("a chain leads to a free or bad cluster"));
                }
                n => c = n,
            }
        }
    }

    /// `count` free clusters, in order from the hint (wrapping round);
    /// nothing is marked yet.
    fn take<E>(&mut self, count: usize) -> Result<Vec<u32>, Error<E>> {
        let mut out: Vec<u32> = Vec::new();
        out.try_reserve_exact(count).map_err(|_| Error::NoMemory)?;
        let total = self.g.clusters + 2;
        let mut c = self.hint.clamp(2, total - 1);
        let mut looked = 0;
        while out.len() < count && looked < self.g.clusters {
            if self.fat[c as usize] & MASK == 0 {
                out.try_push(c).map_err(|_| Error::NoMemory)?;
            }
            looked += 1;
            c = if c + 1 >= total { 2 } else { c + 1 };
        }
        if out.len() < count {
            return Err(Error::Full { free: out.len() as u32, need: count as u32 });
        }
        Ok(out)
    }

    /// Marks `chain` as a chain (its last cluster the end).
    fn link<E>(&mut self, chain: &[u32]) -> Result<(), Error<E>> {
        for w in chain.windows(2) {
            self.set(w[0], w[1])?;
        }
        if let Some(&last) = chain.last() {
            self.set(last, EOC)?;
            self.hint = last + 1;
        }
        Ok(())
    }

    /// Writes the FAT's changed sectors into every copy (the active one
    /// only when mirroring is off), and FSInfo's counts as unknown the
    /// first time.
    fn write_fat<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        self.dirty.sort_unstable();
        let per = SECTOR / 4;
        let mut buf = [0u8; SECTOR];
        for &k in &self.dirty {
            let from = k as usize * per;
            for (i, slot) in buf.chunks_exact_mut(4).enumerate() {
                let v = self.fat.get(from + i).copied().unwrap_or(0);
                slot.copy_from_slice(&v.to_le_bytes());
            }
            match self.g.active {
                Some(_) => io.write(self.g.fat_start + u64::from(k), &buf).map_err(Error::Write)?,
                None => {
                    for copy in 0..self.g.fats {
                        let at = u64::from(self.g.reserved)
                            + u64::from(copy) * u64::from(self.g.fat_sectors)
                            + u64::from(k);
                        io.write(at, &buf).map_err(Error::Write)?;
                    }
                }
            }
        }
        self.dirty.clear();
        if !self.fsinfo_done {
            self.fsinfo_done = true;
            let at = u64::from(self.g.fsinfo);
            if at > 0 && at < u64::from(self.g.reserved) {
                let mut fi = [0u8; SECTOR];
                io.read(at, &mut fi).map_err(Error::Read)?;
                if u32_at(&fi, 0) == 0x4161_5252
                    && u32_at(&fi, 484) == 0x6141_7272
                    && (u32_at(&fi, 488) != u32::MAX || u32_at(&fi, 492) != u32::MAX)
                {
                    put32(&mut fi, 488, u32::MAX);
                    put32(&mut fi, 492, u32::MAX);
                    io.write(at, &fi).map_err(Error::Write)?;
                }
            }
        }
        Ok(())
    }

    /// Writes `bytes` (whole clusters) into `chain`'s clusters, runs of
    /// neighbours in writes of up to CHUNK.
    fn write_chain<I: Io>(
        &self,
        io: &mut I,
        chain: &[u32],
        bytes: &[u8],
    ) -> Result<(), Error<I::Error>> {
        let cb = self.cluster_bytes();
        let per_write = (CHUNK / cb).max(1);
        let mut i = 0;
        while i < chain.len() {
            let mut j = i + 1;
            while j < chain.len() && chain[j] == chain[j - 1] + 1 && j - i < per_write {
                j += 1;
            }
            io.write(self.sector_of(chain[i]), &bytes[i * cb..j * cb]).map_err(Error::Write)?;
            i = j;
        }
        Ok(())
    }

    fn read_dir<I: Io>(&self, io: &mut I, first: u32) -> Result<Dir, Error<I::Error>> {
        let chain = self.chain(first)?;
        let cb = self.cluster_bytes();
        // A FAT directory holds at most 65536 entries.
        if chain.len() * cb > 65_536 * SLOT {
            return Err(Error::Volume("a directory longer than FAT allows"));
        }
        let mut bytes: Vec<u8> = Vec::new();
        bytes.try_reserve_exact(chain.len() * cb).map_err(|_| Error::NoMemory)?;
        bytes.resize(chain.len() * cb, 0);
        for (k, &c) in chain.iter().enumerate() {
            io.read(self.sector_of(c), &mut bytes[k * cb..(k + 1) * cb]).map_err(Error::Read)?;
        }
        Ok(Dir { chain, bytes })
    }

    /// The entry `name` in directory `first`.
    fn find<I: Io>(
        &self,
        io: &mut I,
        first: u32,
        name: &str,
    ) -> Result<(Dir, Option<Found>), Error<I::Error>> {
        let dir = self.read_dir(io, first)?;
        let mut hit = None;
        scan(&dir.bytes, |f, long| {
            if names_match(long, &f.short, name) {
                hit = Some(*f);
                return true;
            }
            false
        });
        Ok((dir, hit))
    }

    /// The names of the files in directory `first` (their long names,
    /// else their short ones), each handed to `f` as UTF-16 units.
    pub fn names<I: Io>(
        &self,
        io: &mut I,
        first: u32,
        mut f: impl FnMut(&[u16]),
    ) -> Result<(), Error<I::Error>> {
        let dir = self.read_dir(io, first)?;
        scan(&dir.bytes, |e, long| {
            if e.attr & ATTR_DIR == 0 {
                match long {
                    Some(l) => f(l),
                    None => {
                        let mut units = [0u16; 12];
                        let mut n = 0;
                        for u in short_units(&e.short) {
                            units[n] = u;
                            n += 1;
                        }
                        f(&units[..n]);
                    }
                }
            }
            false
        });
        Ok(())
    }

    /// The root directory's first cluster.
    pub fn root(&self) -> u32 {
        self.g.root
    }

    /// The directory `name` in the root: its first cluster; made (empty)
    /// if it is not there.
    pub fn directory<I: Io>(
        &mut self,
        io: &mut I,
        name: &str,
        stamp: Stamp,
    ) -> Result<u32, Error<I::Error>> {
        self.directory_in(io, self.g.root, name, stamp)
    }

    /// The directory `name` in directory `parent` (a first cluster): its
    /// first cluster; made (empty) if it is not there. Its cluster and
    /// the FAT reach the medium before the entry naming it (`barrier`).
    pub fn directory_in<I: Io>(
        &mut self,
        io: &mut I,
        parent: u32,
        name: &str,
        stamp: Stamp,
    ) -> Result<u32, Error<I::Error>> {
        if !valid(name) {
            return Err(Error::Name);
        }
        let (dir, hit) = self.find(io, parent, name)?;
        if let Some(f) = hit {
            if f.attr & ATTR_DIR == 0 || !self.valid_cluster(f.first) {
                return Err(Error::Name);
            }
            return Ok(f.first);
        }
        let me = self.new_dir_cluster(io, parent, stamp)?;
        self.add_entry(io, dir, name, ATTR_DIR, me, 0, stamp)?;
        Ok(me)
    }

    /// A cluster for a new directory in `parent`: "." and "..", the rest
    /// free; written and linked, the FAT on the medium (`barrier`), so an
    /// entry may name it next.
    fn new_dir_cluster<I: Io>(
        &mut self,
        io: &mut I,
        parent: u32,
        stamp: Stamp,
    ) -> Result<u32, Error<I::Error>> {
        let me = self.take(1)?;
        let mut bytes: Vec<u8> = Vec::new();
        bytes.try_reserve_exact(self.cluster_bytes()).map_err(|_| Error::NoMemory)?;
        bytes.resize(self.cluster_bytes(), 0);
        short_entry(&mut bytes[..SLOT], b".          ", ATTR_DIR, me[0], 0, stamp);
        // ".." of a directory in the root names cluster 0.
        let up = if parent == self.g.root { 0 } else { parent };
        short_entry(&mut bytes[SLOT..2 * SLOT], b"..         ", ATTR_DIR, up, 0, stamp);
        self.write_chain(io, &me, &bytes)?;
        self.link(&me)?;
        self.write_fat(io)?;
        io.barrier().map_err(Error::Write)?;
        Ok(me[0])
    }

    /// The directory at `path` (`/`-separated, from the root), each part
    /// made where it is not there: its first cluster.
    pub fn directories<I: Io>(
        &mut self,
        io: &mut I,
        path: &str,
        stamp: Stamp,
    ) -> Result<u32, Error<I::Error>> {
        let mut at = self.g.root;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            at = self.directory_in(io, at, part, stamp)?;
        }
        Ok(at)
    }

    /// The entry `name` in directory `dir` (None: not there).
    pub fn lookup<I: Io>(
        &self,
        io: &mut I,
        dir: u32,
        name: &str,
    ) -> Result<Option<Node>, Error<I::Error>> {
        let (_, hit) = self.find(io, dir, name)?;
        Ok(hit.map(|f| Node { first: f.first, dir: f.attr & ATTR_DIR != 0, size: f.size }))
    }

    /// The file or directory at `path` (`/`-separated, from the root;
    /// None: a part is not there or is a file before the last).
    pub fn resolve<I: Io>(&self, io: &mut I, path: &str) -> Result<Option<Node>, Error<I::Error>> {
        let mut at = Node { first: self.g.root, dir: true, size: 0 };
        for part in path.split('/').filter(|p| !p.is_empty()) {
            if !at.dir {
                return Ok(None);
            }
            match self.lookup(io, at.first, part)? {
                Some(n) => at = n,
                None => return Ok(None),
            }
        }
        Ok(Some(at))
    }

    /// The bytes of file `node` (as `lookup` or `resolve` found it): its
    /// chain read whole, cut to its size.
    pub fn read_file<I: Io>(&self, io: &mut I, node: Node) -> Result<Vec<u8>, Error<I::Error>> {
        if node.dir {
            return Err(Error::Name);
        }
        let chain = self.chain(node.first)?;
        let cb = self.cluster_bytes();
        let size = node.size as usize;
        if chain.len() * cb < size {
            return Err(Error::Volume("a file's chain is shorter than its size"));
        }
        let mut bytes: Vec<u8> = Vec::new();
        bytes.try_reserve_exact(chain.len() * cb).map_err(|_| Error::NoMemory)?;
        bytes.resize(chain.len() * cb, 0);
        let mut i = 0;
        let per_read = (CHUNK / cb).max(1);
        while i < chain.len() {
            let mut j = i + 1;
            while j < chain.len() && chain[j] == chain[j - 1] + 1 && j - i < per_read {
                j += 1;
            }
            io.read(self.sector_of(chain[i]), &mut bytes[i * cb..j * cb]).map_err(Error::Read)?;
            i = j;
        }
        bytes.truncate(size);
        Ok(bytes)
    }

    /// The names of the directories in directory `first` ("." and ".."
    /// left out), each handed to `f` as UTF-16 units.
    pub fn dir_names<I: Io>(
        &self,
        io: &mut I,
        first: u32,
        mut f: impl FnMut(&[u16]),
    ) -> Result<(), Error<I::Error>> {
        let dir = self.read_dir(io, first)?;
        scan(&dir.bytes, |e, long| {
            if e.attr & ATTR_DIR != 0 {
                match long {
                    Some(l) => f(l),
                    None => {
                        let mut units = [0u16; 12];
                        let mut n = 0;
                        for u in short_units(&e.short) {
                            units[n] = u;
                            n += 1;
                        }
                        f(&units[..n]);
                    }
                }
            }
            false
        });
        Ok(())
    }

    /// Removes `name` from directory `dir`: a file, or a directory with
    /// everything in it. The entry goes first (the sector of its short
    /// entry, then its long-name entries'), on the medium before any of
    /// its clusters is freed (`barrier`): cut short, a removal leaves the
    /// entry whole, or clusters marked used that no entry names. False:
    /// it was not there.
    pub fn remove<I: Io>(
        &mut self,
        io: &mut I,
        dir: u32,
        name: &str,
    ) -> Result<bool, Error<I::Error>> {
        let (d, hit) = self.find(io, dir, name)?;
        let Some(f) = hit else { return Ok(false) };
        // Every chain under it, gathered before anything is written.
        let mut chains: Vec<u32> = Vec::new();
        self.gather(io, f.first, f.attr & ATTR_DIR != 0, &mut chains, 0)?;
        // The long-name entries before it that belong to it.
        let mut first_slot = f.slot;
        while first_slot > 0 {
            let e = &d.bytes[(first_slot - 1) * SLOT..first_slot * SLOT];
            if e[0] != 0xe5 && e[0] != 0 && e[11] & 0x3f == ATTR_LONG {
                first_slot -= 1;
            } else {
                break;
            }
        }
        let mut bytes = d.bytes.clone_try()?;
        for i in first_slot..=f.slot {
            bytes[i * SLOT] = 0xe5;
        }
        let short_sector = f.slot * SLOT / SECTOR;
        let mut order: Vec<usize> = Vec::new();
        order.try_push(short_sector).map_err(|_| Error::NoMemory)?;
        for k in (first_slot * SLOT / SECTOR)..short_sector {
            order.try_push(k).map_err(|_| Error::NoMemory)?;
        }
        for k in order {
            let lba = self.dir_sector(&d, k)?;
            io.write(lba, &bytes[k * SECTOR..(k + 1) * SECTOR]).map_err(Error::Write)?;
        }
        io.barrier().map_err(Error::Write)?;
        for c in chains {
            self.set(c, 0)?;
        }
        self.write_fat(io)?;
        Ok(true)
    }

    /// The clusters of the file or directory at `first` and, for a
    /// directory, of everything in it, into `out`.
    fn gather<I: Io>(
        &self,
        io: &mut I,
        first: u32,
        is_dir: bool,
        out: &mut Vec<u32>,
        depth: usize,
    ) -> Result<(), Error<I::Error>> {
        // Deeper than any path FAT can name (255 units, two a level).
        if depth > 128 {
            return Err(Error::Volume("directories nested deeper than a path can be"));
        }
        if is_dir {
            let dir = self.read_dir(io, first)?;
            let mut inner: Vec<(u32, bool)> = Vec::new();
            let mut failed = false;
            scan(&dir.bytes, |e, _| {
                if e.first != 0 {
                    failed |= inner.try_push((e.first, e.attr & ATTR_DIR != 0)).is_err();
                }
                failed
            });
            if failed {
                return Err(Error::NoMemory);
            }
            for (c, d) in inner {
                self.gather(io, c, d, out, depth + 1)?;
            }
            out.try_extend_from_slice(&dir.chain).map_err(|_| Error::NoMemory)?;
        } else {
            let chain = self.chain(first)?;
            out.try_extend_from_slice(&chain).map_err(|_| Error::NoMemory)?;
        }
        Ok(())
    }

    /// A new, empty directory `name` (an upper-case 8.3 name: one slot)
    /// in directory `dir`, its entry in the sector that holds the short
    /// entry of `beside`, so that `swap` can exchange the two in one
    /// write. Error::NotOneSector when that sector has no free slot;
    /// Error::Name when `name` is there already or not such a name.
    pub fn directory_beside<I: Io>(
        &mut self,
        io: &mut I,
        dir: u32,
        name: &str,
        beside: &str,
        stamp: Stamp,
    ) -> Result<u32, Error<I::Error>> {
        let short = short_of(name).ok_or(Error::Name)?;
        let (d, hit) = self.find(io, dir, name)?;
        if hit.is_some() {
            return Err(Error::Name);
        }
        let mut target = None;
        scan(&d.bytes, |f, long| {
            if names_match(long, &f.short, beside) {
                target = Some(f.slot);
                return true;
            }
            false
        });
        let at = target.ok_or(Error::Name)?;
        let per = SECTOR / SLOT;
        let sector = at / per;
        let end = scan(&d.bytes, |_, _| false);
        let have = d.bytes.len() / SLOT;
        let slot = (sector * per..(sector + 1) * per)
            .find(|&i| i < have && (i >= end || d.bytes[i * SLOT] == 0xe5))
            .ok_or(Error::NotOneSector)?;
        let me = self.new_dir_cluster(io, dir, stamp)?;
        let mut bytes = d.bytes.clone_try()?;
        // Past the old end marker, the slot after it ends the directory
        // (on the medium first when it is in the next sector: a reader
        // past the marker sees nothing new until the entry is there).
        if slot >= end && slot + 1 < have && bytes[(slot + 1) * SLOT] != 0 {
            bytes[(slot + 1) * SLOT] = 0;
            let next = (slot + 1) / per;
            if next != sector {
                let lba = self.dir_sector(&d, next)?;
                io.write(lba, &bytes[next * SECTOR..(next + 1) * SECTOR]).map_err(Error::Write)?;
            }
        }
        short_entry(&mut bytes[slot * SLOT..(slot + 1) * SLOT], &short, ATTR_DIR, me, 0, stamp);
        let lba = self.dir_sector(&d, sector)?;
        io.write(lba, &bytes[sector * SECTOR..(sector + 1) * SECTOR]).map_err(Error::Write)?;
        Ok(me)
    }

    /// Exchanges what the entries `a` and `b` of directory `dir` name
    /// (their first clusters and sizes): one write of the sector both
    /// short entries are in, so cut short at any point the volume has
    /// both as they were or both exchanged. Error::NotOneSector when
    /// they are in different sectors; Error::Name when one is not there.
    /// Barriers before and after: what they name is on the medium first,
    /// and the exchange before anything the caller writes next.
    pub fn swap<I: Io>(
        &mut self,
        io: &mut I,
        dir: u32,
        a: &str,
        b: &str,
    ) -> Result<(), Error<I::Error>> {
        let d = self.read_dir(io, dir)?;
        let (mut fa, mut fb) = (None, None);
        scan(&d.bytes, |f, long| {
            if fa.is_none() && names_match(long, &f.short, a) {
                fa = Some(f.slot);
            } else if fb.is_none() && names_match(long, &f.short, b) {
                fb = Some(f.slot);
            }
            fa.is_some() && fb.is_some()
        });
        let (Some(sa), Some(sb)) = (fa, fb) else { return Err(Error::Name) };
        let sector = sa * SLOT / SECTOR;
        if sb * SLOT / SECTOR != sector {
            return Err(Error::NotOneSector);
        }
        let mut s = [0u8; SECTOR];
        s.copy_from_slice(&d.bytes[sector * SECTOR..(sector + 1) * SECTOR]);
        let (oa, ob) = (sa * SLOT % SECTOR, sb * SLOT % SECTOR);
        for (from, len) in [(20usize, 2usize), (26, 2), (28, 4)] {
            for i in 0..len {
                s.swap(oa + from + i, ob + from + i);
            }
        }
        io.barrier().map_err(Error::Write)?;
        let lba = self.dir_sector(&d, sector)?;
        io.write(lba, &s).map_err(Error::Write)?;
        io.barrier().map_err(Error::Write)
    }

    /// Writes file `name` in directory `dir` (a first cluster that
    /// `directory` gave, or the root's) with `data`: made if it is not
    /// there, else its bytes replaced, copy-on-write (the module's
    /// comment says in which order).
    pub fn put<I: Io>(
        &mut self,
        io: &mut I,
        dir: u32,
        name: &str,
        data: &[u8],
        stamp: Stamp,
    ) -> Result<(), Error<I::Error>> {
        if !valid(name) {
            return Err(Error::Name);
        }
        let size =
            u32::try_from(data.len()).map_err(|_| Error::Full { free: 0, need: u32::MAX })?;
        let (d, hit) = self.find(io, dir, name)?;
        if hit.is_some_and(|f| f.attr & ATTR_DIR != 0) {
            return Err(Error::Name);
        }
        let old = match hit {
            Some(f) => self.chain(f.first)?,
            None => Vec::new(),
        };
        // The new clusters, written and linked.
        let cb = self.cluster_bytes();
        let count = data.len().div_ceil(cb);
        let chain = self.take(count)?;
        let mut i = 0;
        let mut buf: Vec<u8> = Vec::new();
        let run = (CHUNK / cb).max(1);
        buf.try_reserve_exact(run * cb).map_err(|_| Error::NoMemory)?;
        while i < chain.len() {
            let j = (i + run).min(chain.len());
            buf.clear();
            let from = i * cb;
            let to = (j * cb).min(data.len());
            buf.try_extend_from_slice(&data[from..to]).map_err(|_| Error::NoMemory)?;
            buf.resize((j - i) * cb, 0);
            self.write_chain(io, &chain[i..j], &buf)?;
            i = j;
        }
        self.link(&chain)?;
        self.write_fat(io)?;
        // The bytes and their chain on the medium before an entry names
        // them.
        io.barrier().map_err(Error::Write)?;
        let first = chain.first().copied().unwrap_or(0);
        match hit {
            None => self.add_entry(io, d, name, ATTR_ARCHIVE, first, size, stamp),
            Some(f) => {
                // The switch: the one sector holding the short entry.
                let at = f.slot * SLOT;
                let sector = at / SECTOR;
                let mut s = [0u8; SECTOR];
                s.copy_from_slice(&d.bytes[sector * SECTOR..(sector + 1) * SECTOR]);
                let e = &mut s[at % SECTOR..at % SECTOR + SLOT];
                put16(e, 20, (first >> 16) as u16);
                put16(e, 26, first as u16);
                put32(e, 28, size);
                put16(e, 18, stamp.date);
                put16(e, 22, stamp.time);
                put16(e, 24, stamp.date);
                let lba = self.dir_sector(&d, sector)?;
                io.write(lba, &s).map_err(Error::Write)?;
                // The switch on the medium before its old clusters can be
                // handed out again.
                io.barrier().map_err(Error::Write)?;
                // The old chain freed.
                for &c in &old {
                    self.set(c, 0)?;
                }
                self.write_fat(io)
            }
        }
    }

    /// The volume's sector of the directory's `k`-th sector.
    fn dir_sector<E>(&self, d: &Dir, k: usize) -> Result<u64, Error<E>> {
        let per = self.g.per_cluster as usize;
        let c = *d.chain.get(k / per).ok_or(Error::Volume("a directory shorter than read"))?;
        Ok(self.sector_of(c) + (k % per) as u64)
    }

    /// Adds `name`'s entries (long-name entries, then the short one) to
    /// the directory read as `d`: into the first run of free slots
    /// long enough, a cluster added if there is none. The new sectors in
    /// ascending order, so the short entry's goes last.
    #[allow(clippy::too_many_arguments)]
    fn add_entry<I: Io>(
        &mut self,
        io: &mut I,
        mut d: Dir,
        name: &str,
        attr: u8,
        cluster: u32,
        size: u32,
        stamp: Stamp,
    ) -> Result<(), Error<I::Error>> {
        // The short name: its own, or one generated, unique here.
        let short = match short_of(name) {
            Some(s) => s,
            None => {
                let mut n = 1;
                loop {
                    let s = short_for(name, n);
                    let mut taken = false;
                    scan(&d.bytes, |f, _| {
                        taken |= f.short == s;
                        taken
                    });
                    if !taken {
                        break s;
                    }
                    n += 1;
                    if n > 999_999 {
                        return Err(Error::Name);
                    }
                }
            }
        };
        let long =
            if short_of(name).is_some() { 0 } else { name.encode_utf16().count().div_ceil(13) };
        let slots = long + 1;
        // The first free run long enough (past the end marker every slot
        // is free).
        let end = scan(&d.bytes, |_, _| false);
        let have = d.bytes.len() / SLOT;
        let free = |i: usize| i >= end || d.bytes[i * SLOT] == 0xe5;
        let mut start = 0;
        let mut i = 0;
        while i - start < slots && i < have {
            if !free(i) {
                start = i + 1;
            }
            i += 1;
        }
        if start + slots > have {
            let cb = self.cluster_bytes();
            let more = (start + slots - have) * SLOT;
            let extra = self.take(more.div_ceil(cb))?;
            let old_len = d.bytes.len();
            d.bytes.try_reserve_exact(extra.len() * cb).map_err(|_| Error::NoMemory)?;
            d.bytes.resize(old_len + extra.len() * cb, 0);
            // The new clusters zeroed on the disk first (a reader past the
            // old end sees an end marker), then linked.
            self.write_chain(io, &extra, &d.bytes[old_len..])?;
            let tail = *d.chain.last().ok_or(Error::Volume("an empty directory chain"))?;
            self.set(tail, extra[0])?;
            self.link(&extra)?;
            self.write_fat(io)?;
            io.barrier().map_err(Error::Write)?;
            d.chain.try_extend_from_slice(&extra).map_err(|_| Error::NoMemory)?;
        }
        let before = d.bytes.clone_try()?;
        // The entries.
        let sum = checksum(&short);
        let units_len = name.encode_utf16().count();
        for k in 0..long {
            let ord = long - k; // the first slot holds the last part
            let e = &mut d.bytes[(start + k) * SLOT..(start + k + 1) * SLOT];
            e.fill(0);
            e[0] = ord as u8 | if k == 0 { 0x40 } else { 0 };
            e[11] = ATTR_LONG;
            e[13] = sum;
            for (j, off) in LONG_OFFSETS.iter().enumerate() {
                let i = (ord - 1) * 13 + j;
                let u = match name.encode_utf16().nth(i) {
                    Some(u) => u,
                    None if i == units_len => 0,
                    None => 0xffff,
                };
                put16(e, *off, u);
            }
        }
        let s = start + long;
        short_entry(&mut d.bytes[s * SLOT..(s + 1) * SLOT], &short, attr, cluster, size, stamp);
        // Past the old end marker, the slot after the new entries ends the
        // directory (it is zero already in a cluster just added).
        if s + 1 < d.bytes.len() / SLOT && s >= end {
            d.bytes[(s + 1) * SLOT] = 0;
        }
        for k in 0..d.bytes.len() / SECTOR {
            let now = &d.bytes[k * SECTOR..(k + 1) * SECTOR];
            if before.get(k * SECTOR..(k + 1) * SECTOR) == Some(now) {
                continue;
            }
            let lba = self.dir_sector(&d, k)?;
            io.write(lba, now).map_err(Error::Write)?;
        }
        Ok(())
    }
}

/// A copy of a vector's bytes, fallibly.
trait CloneTry {
    fn clone_try<E>(&self) -> Result<Vec<u8>, Error<E>>;
}

impl CloneTry for Vec<u8> {
    fn clone_try<E>(&self) -> Result<Vec<u8>, Error<E>> {
        crate::mm::heap::try_to_vec(self).map_err(|_| Error::NoMemory)
    }
}

fn short_entry(e: &mut [u8], name: &[u8; 11], attr: u8, cluster: u32, size: u32, stamp: Stamp) {
    e.fill(0);
    e[..11].copy_from_slice(name);
    e[11] = attr;
    put16(e, 14, stamp.time);
    put16(e, 16, stamp.date);
    put16(e, 18, stamp.date);
    put16(e, 20, (cluster >> 16) as u16);
    put16(e, 22, stamp.time);
    put16(e, 24, stamp.date);
    put16(e, 26, cluster as u16);
    put32(e, 28, size);
}

#[cfg(test)]
pub(crate) mod tests;
