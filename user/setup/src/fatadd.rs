//! Adding files to a FAT32 volume that is already there: an EFI system
//! partition another system made (Windows', a Linux distribution's),
//! which a free-space install reuses (ROADMAP IN step 4, ARCHITECTURE
//! "Installing gala onto a disk"). From Microsoft's FAT specification
//! ("FAT: General Overview of On-Disk Format", 1.03): the BPB read and
//! checked, the FAT read whole, directories followed through their
//! cluster chains, long names read and written.
//!
//! What is there is never changed: no file is overwritten, deleted or
//! moved. A path that exists (or a file where a directory of a path
//! is) is refused before anything is written, and so is a volume
//! without the room. New entries go into free slots of the existing
//! directories (a deleted entry's, or past the end marker), and a
//! directory with too few is made longer by a cluster added to its
//! chain. The writes come in an order that keeps the volume readable at
//! each point: the files' and new directories' clusters first, then the
//! FAT (each copy, or the active one when mirroring is off), then the
//! existing directories' sectors that link the new tree in, then FSInfo.
//! An add cut short leaves at worst clusters marked used that no entry
//! names (what a volume check reclaims), never an entry naming clusters
//! not written.
//!
//! Limits: FAT32 only (a FAT12 or FAT16 volume is refused, said so),
//! 512-byte sectors, ASCII names compared without regard to case.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::fat32::{SECTOR, long_entries, name_entries, put32, short_entry, short_of};

/// The volume's sectors (relative to its first).
pub trait Sectors {
    type Error;
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), Self::Error>;
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error<E> {
    /// Not a FAT32 volume gala can add to: why.
    NotFat32(String),
    /// A path that is there already (or has a file where a directory of
    /// it is).
    Exists(String),
    /// Too little room: the free bytes and the bytes the files need.
    Full {
        free: u64,
        need: u64,
    },
    /// A path with an empty part, or given twice.
    BadPath,
    NoMemory,
    Io(E),
}

const END: u32 = 0x0fff_ffff;
const MASK: u32 = 0x0fff_ffff;
const SLOT: usize = 32;
const ATTR_DIR: u8 = 0x10;
const ATTR_LABEL: u8 = 0x08;
const ATTR_LONG: u8 = 0x0f;

/// An open volume: its geometry and its FAT.
pub struct Volume {
    pub per_cluster: u32,
    reserved: u32,
    fats: u32,
    fat_sectors: u32,
    /// The FAT copy in use when mirroring is off (ExtFlags bit 7).
    active: Option<u32>,
    root: u32,
    fsinfo: u32,
    /// The clusters there are (numbered 2 to clusters + 1).
    pub clusters: u32,
    /// The FAT's entries as on disk (high 4 bits kept).
    fat: Vec<u32>,
}

/// An entry of a directory.
struct Found {
    long: Option<String>,
    short: [u8; 11],
    dir: bool,
    first: u32,
}

impl Found {
    fn is(&self, name: &str) -> bool {
        if self.long.as_deref().is_some_and(|l| l.eq_ignore_ascii_case(name)) {
            return true;
        }
        let base = trim(&self.short[..8]);
        let ext = trim(&self.short[8..]);
        let (b, e) = name.rsplit_once('.').unwrap_or((name, ""));
        base.eq_ignore_ascii_case(b.as_bytes()) && ext.eq_ignore_ascii_case(e.as_bytes())
    }
}

fn trim(b: &[u8]) -> &[u8] {
    let end = b.iter().rposition(|&c| c != b' ').map_or(0, |i| i + 1);
    &b[..end]
}

/// A directory as read: its clusters and bytes, its entries.
struct Dir {
    first: u32,
    chain: Vec<u32>,
    bytes: Vec<u8>,
    found: Vec<Found>,
    /// The slot of the end marker (the slots from there are free), or the
    /// slot count.
    end: usize,
}

impl Dir {
    fn slots(&self) -> usize {
        self.bytes.len() / SLOT
    }

    fn free(&self, i: usize) -> bool {
        i >= self.end || self.bytes.get(i * SLOT).is_none_or(|&b| b == 0xe5)
    }
}

/// An existing directory an add goes into: the new children (each with
/// the slot its entries start at) and the clusters added to it.
struct Touched {
    dir: Dir,
    children: Vec<(usize, usize)>,
    added: Vec<u32>,
}

impl Touched {
    fn new(dir: Dir) -> Touched {
        Touched { dir, children: Vec::new(), added: Vec::new() }
    }
}

enum Parent {
    /// An existing directory (its index in the plan's `dirs`).
    Old(usize),
    /// A directory being made (its index in `nodes`).
    New(usize),
}

struct Node {
    name: String,
    short: [u8; 11],
    parent: Parent,
    /// The file's index, or None (a directory).
    file: Option<usize>,
    children: Vec<usize>,
    chain: Vec<u32>,
}

/// What an add will do, checked: the new nodes, the existing directories
/// they go into (with the slot each child's entries start at and the
/// clusters added to them), the clusters it takes.
pub struct Plan {
    dirs: Vec<Touched>,
    nodes: Vec<Node>,
    /// Clusters it needs and the free ones there are.
    pub need: u32,
    pub free: u32,
}

impl Plan {
    /// The bytes it takes and the free bytes there are.
    pub fn bytes(&self, v: &Volume) -> (u64, u64) {
        let cb = u64::from(v.per_cluster) * SECTOR as u64;
        (u64::from(self.need) * cb, u64::from(self.free) * cb)
    }
}

fn no_memory<E, T>(_: T) -> Error<E> {
    Error::NoMemory
}

fn u16_at(b: &[u8], at: usize) -> u32 {
    u32::from(u16::from_le_bytes([b[at], b[at + 1]]))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl Volume {
    /// Reads the BPB and the FAT of the volume on a partition of
    /// `partition_sectors` sectors, refusing what is not FAT32 (with why).
    pub fn open<S: Sectors>(s: &mut S, partition_sectors: u64) -> Result<Volume, Error<S::Error>> {
        let not = |why: String| Err(Error::NotFat32(why));
        let mut bs = [0u8; SECTOR];
        s.read(0, &mut bs).map_err(Error::Io)?;
        if bs[510] != 0x55 || bs[511] != 0xaa {
            return not(String::from("no boot sector (no 0x55AA signature)"));
        }
        let bytes_per_sector = u16_at(&bs, 11);
        if bytes_per_sector != SECTOR as u32 {
            return not(format!("sectors of {bytes_per_sector} bytes, not 512"));
        }
        let per_cluster = u32::from(bs[13]);
        let reserved = u16_at(&bs, 14);
        let fats = u32::from(bs[16]);
        if !per_cluster.is_power_of_two() || reserved == 0 || fats == 0 {
            return not(String::from("a damaged BPB"));
        }
        if u16_at(&bs, 17) != 0 || u16_at(&bs, 22) != 0 {
            return not(String::from("FAT12 or FAT16 (gala adds files to FAT32 only)"));
        }
        let total = if u16_at(&bs, 19) != 0 { u16_at(&bs, 19) } else { u32_at(&bs, 32) };
        let fat_sectors = u32_at(&bs, 36);
        let ext_flags = u16_at(&bs, 40);
        let root = u32_at(&bs, 44);
        let fsinfo = u16_at(&bs, 48);
        if u64::from(total) > partition_sectors {
            return not(format!(
                "a volume of {total} sectors on a partition of {partition_sectors}"
            ));
        }
        let meta = reserved + fats * fat_sectors;
        let Some(data) = total.checked_sub(meta) else {
            return not(String::from("a damaged BPB"));
        };
        let clusters = data / per_cluster;
        if clusters < 65_525 {
            return not(format!(
                "FAT12 or FAT16 ({clusters} clusters; gala adds files to FAT32 only)"
            ));
        }
        if fat_sectors == 0
            || u64::from(fat_sectors) * 128 < u64::from(clusters) + 2
            || root < 2
            || root >= clusters + 2
        {
            return not(String::from("a damaged BPB"));
        }
        let active = (ext_flags & 0x80 != 0).then_some(ext_flags & 0x0f);
        if active.is_some_and(|a| a >= fats) {
            return not(String::from("a damaged BPB (no such active FAT)"));
        }
        let n = clusters as usize + 2;
        let mut fat = Vec::new();
        fat.try_reserve_exact(n).map_err(no_memory)?;
        let base = u64::from(reserved + active.unwrap_or(0) * fat_sectors);
        let mut chunk = [0u8; 64 * SECTOR];
        let mut sector = 0u32;
        while fat.len() < n {
            let count = (fat_sectors - sector).min(64);
            let buf = &mut chunk[..count as usize * SECTOR];
            s.read(base + u64::from(sector), buf).map_err(Error::Io)?;
            for e in buf.chunks_exact(4) {
                if fat.len() < n {
                    fat.push(u32::from_le_bytes([e[0], e[1], e[2], e[3]]));
                }
            }
            sector += count;
        }
        Ok(Volume { per_cluster, reserved, fats, fat_sectors, active, root, fsinfo, clusters, fat })
    }

    fn cluster_bytes(&self) -> usize {
        self.per_cluster as usize * SECTOR
    }

    fn sector_of(&self, cluster: u32) -> u64 {
        u64::from(self.reserved + self.fats * self.fat_sectors)
            + u64::from(cluster - 2) * u64::from(self.per_cluster)
    }

    fn next(&self, c: u32) -> u32 {
        self.fat.get(c as usize).map_or(END, |e| e & MASK)
    }

    /// The free clusters.
    pub fn free(&self) -> u32 {
        self.fat[2..].iter().filter(|&&e| e & MASK == 0).count() as u32
    }

    fn chain<E>(&self, first: u32) -> Result<Vec<u32>, Error<E>> {
        let mut chain = Vec::new();
        let mut c = first;
        while (2..self.clusters + 2).contains(&c) {
            if chain.len() > self.clusters as usize {
                return Err(Error::NotFat32(format!("a cluster chain from {first} that loops")));
            }
            chain.try_reserve(1).map_err(no_memory)?;
            chain.push(c);
            c = self.next(c);
        }
        Ok(chain)
    }

    /// Reads `chain`'s clusters, runs of neighbours in one read each.
    fn read_chain<S: Sectors>(&self, s: &mut S, chain: &[u32]) -> Result<Vec<u8>, Error<S::Error>> {
        let cb = self.cluster_bytes();
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(chain.len() * cb).map_err(no_memory)?;
        bytes.resize(chain.len() * cb, 0);
        let mut i = 0;
        while i < chain.len() {
            let mut j = i + 1;
            while j < chain.len() && chain[j] == chain[j - 1] + 1 && j - i < 128 {
                j += 1;
            }
            s.read(self.sector_of(chain[i]), &mut bytes[i * cb..j * cb]).map_err(Error::Io)?;
            i = j;
        }
        Ok(bytes)
    }

    fn read_dir<S: Sectors>(&self, s: &mut S, first: u32) -> Result<Dir, Error<S::Error>> {
        let chain = self.chain(first)?;
        let bytes = self.read_chain(s, &chain)?;
        let mut found = Vec::new();
        let mut long: Vec<u16> = Vec::new();
        let mut end = bytes.len() / SLOT;
        for (i, e) in bytes.chunks_exact(SLOT).enumerate() {
            if e[0] == 0 {
                end = i;
                break;
            }
            if e[0] == 0xe5 {
                long.clear();
                continue;
            }
            if e[11] & 0x3f == ATTR_LONG {
                if e[0] & 0x40 != 0 {
                    long.clear();
                }
                let mut part: Vec<u16> = Vec::new();
                part.try_reserve(13 + long.len()).map_err(no_memory)?;
                for o in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30] {
                    let u = u16::from_le_bytes([e[o], e[o + 1]]);
                    if u == 0 || u == 0xffff {
                        break;
                    }
                    part.push(u);
                }
                part.extend_from_slice(&long);
                long = part;
                continue;
            }
            let mut short = [0u8; 11];
            short.copy_from_slice(&e[..11]);
            let name = (!long.is_empty()).then(|| String::from_utf16_lossy(&long));
            long.clear();
            if e[11] & ATTR_LABEL != 0 || short[0] == b'.' {
                continue;
            }
            found.try_reserve(1).map_err(no_memory)?;
            found.push(Found {
                long: name,
                short,
                dir: e[11] & ATTR_DIR != 0,
                first: (u16_at(e, 20) << 16) | u16_at(e, 26),
            });
        }
        Ok(Dir { first, chain, bytes, found, end })
    }

    /// What `path` (`/`-separated) is on the volume: Some(true) a
    /// directory, Some(false) a file, None nothing.
    pub fn lookup<S: Sectors>(
        &self,
        s: &mut S,
        path: &str,
    ) -> Result<Option<bool>, Error<S::Error>> {
        let mut dir = self.root;
        let parts: Vec<&str> = path.split('/').collect();
        for (k, part) in parts.iter().enumerate() {
            let d = self.read_dir(s, dir)?;
            let Some(f) = d.found.iter().find(|f| f.is(part)) else { return Ok(None) };
            if k + 1 == parts.len() {
                return Ok(Some(f.dir));
            }
            if !f.dir {
                return Ok(None);
            }
            dir = f.first;
        }
        Ok(None)
    }

    /// Checks that `files` (paths and bytes) can be added: none is there,
    /// and they fit. Nothing is written.
    pub fn plan<S: Sectors>(
        &self,
        s: &mut S,
        files: &[(&str, &[u8])],
    ) -> Result<Plan, Error<S::Error>> {
        let mut dirs: Vec<Touched> = Vec::new();
        let mut nodes: Vec<Node> = Vec::new();
        let root = self.read_dir(s, self.root)?;
        dirs.try_reserve(8).map_err(no_memory)?;
        dirs.push(Touched::new(root));
        for (i, (path, _)) in files.iter().enumerate() {
            let parts: Vec<&str> = path.split('/').collect();
            let mut at = Parent::Old(0);
            for (k, part) in parts.iter().enumerate() {
                if part.is_empty() {
                    return Err(Error::BadPath);
                }
                let last = k + 1 == parts.len();
                let prefix = || {
                    String::from(
                        &path[..parts[..=k].iter().map(|p| p.len() + 1).sum::<usize>() - 1],
                    )
                };
                // An existing directory: its entries, then what is planned
                // in it.
                let planned = match at {
                    Parent::Old(d) => {
                        if let Some(f) = dirs[d].dir.found.iter().find(|f| f.is(part)) {
                            if last || !f.dir {
                                return Err(Error::Exists(prefix()));
                            }
                            let first = f.first;
                            let known = dirs.iter().position(|t| t.dir.first == first);
                            let d = match known {
                                Some(d) => d,
                                None => {
                                    let dir = self.read_dir(s, first)?;
                                    dirs.try_reserve(1).map_err(no_memory)?;
                                    dirs.push(Touched::new(dir));
                                    dirs.len() - 1
                                }
                            };
                            at = Parent::Old(d);
                            continue;
                        }
                        dirs[d]
                            .children
                            .iter()
                            .map(|&(c, _)| c)
                            .find(|&c| nodes[c].name.eq_ignore_ascii_case(part))
                    }
                    Parent::New(n) => nodes[n]
                        .children
                        .iter()
                        .copied()
                        .find(|&c| nodes[c].name.eq_ignore_ascii_case(part)),
                };
                at = match planned {
                    Some(c) if last || nodes[c].file.is_some() => return Err(Error::BadPath),
                    Some(c) => Parent::New(c),
                    None => {
                        nodes.try_reserve(1).map_err(no_memory)?;
                        let n = nodes.len();
                        let parent = match at {
                            Parent::Old(d) => {
                                dirs[d].children.try_reserve(1).map_err(no_memory)?;
                                dirs[d].children.push((n, 0));
                                Parent::Old(d)
                            }
                            Parent::New(p) => {
                                nodes[p].children.try_reserve(1).map_err(no_memory)?;
                                nodes[p].children.push(n);
                                Parent::New(p)
                            }
                        };
                        nodes.push(Node {
                            name: String::from(*part),
                            short: [b' '; 11],
                            parent,
                            file: last.then_some(i),
                            children: Vec::new(),
                            chain: Vec::new(),
                        });
                        Parent::New(n)
                    }
                };
            }
        }

        // Short names, unique in each directory.
        for t in &dirs {
            let children: Vec<usize> = t.children.iter().map(|&(c, _)| c).collect();
            let taken: Vec<[u8; 11]> = t.dir.found.iter().map(|f| f.short).collect();
            name_shorts(&mut nodes, &children, taken)?;
        }
        for n in 0..nodes.len() {
            let children = nodes[n].children.clone();
            name_shorts(&mut nodes, &children, Vec::new())?;
        }

        // The clusters: each new node's, and those added to existing
        // directories without the free slots.
        let cb = self.cluster_bytes();
        let mut need = 0u64;
        let mut counts: Vec<u32> = Vec::new();
        counts.try_reserve_exact(nodes.len()).map_err(no_memory)?;
        for node in &nodes {
            let bytes = match node.file {
                Some(f) => files[f].1.len(),
                None => {
                    let entries: usize =
                        node.children.iter().map(|&c| long_entries(&nodes[c].name) + 1).sum();
                    SLOT * (2 + entries)
                }
            };
            let count = bytes.div_ceil(cb) as u64;
            need += count;
            counts.push(u32::try_from(count).map_err(|_| Error::Full { free: 0, need: u64::MAX })?);
        }
        let mut added: Vec<usize> = Vec::new();
        for Touched { dir, children, .. } in dirs.iter_mut() {
            let slots: usize =
                children.iter().map(|&(c, _)| long_entries(&nodes[c].name) + 1).sum();
            if slots == 0 {
                added.push(0);
                continue;
            }
            // The first run of free slots long enough, past the
            // directory's end if need be.
            let mut start = 0;
            let mut i = 0;
            while i - start < slots {
                if i < dir.slots() && !dir.free(i) {
                    start = i + 1;
                }
                i += 1;
            }
            let mut at = start;
            for child in children.iter_mut() {
                child.1 = at;
                at += long_entries(&nodes[child.0].name) + 1;
            }
            let more = (start + slots).saturating_sub(dir.slots()) * SLOT;
            let extra = more.div_ceil(cb);
            need += extra as u64;
            added.push(extra);
        }
        let free = self.free();
        if need > u64::from(free) {
            let cbu = cb as u64;
            return Err(Error::Full { free: u64::from(free) * cbu, need: need * cbu });
        }

        // The free clusters, lowest first, handed out in order.
        let mut pool = self.fat[2..]
            .iter()
            .enumerate()
            .filter(|(_, e)| *e & MASK == 0)
            .map(|(i, _)| i as u32 + 2);
        for (node, &count) in nodes.iter_mut().zip(&counts) {
            node.chain.try_reserve_exact(count as usize).map_err(no_memory)?;
            node.chain.extend(pool.by_ref().take(count as usize));
        }
        for (t, &extra) in dirs.iter_mut().zip(&added) {
            t.added.try_reserve_exact(extra).map_err(no_memory)?;
            t.added.extend(pool.by_ref().take(extra));
        }
        Ok(Plan { dirs, nodes, need: need as u32, free })
    }

    /// Adds `files` as `plan` (made by [`Volume::plan`] for the same
    /// files) says.
    pub fn commit<S: Sectors>(
        &mut self,
        s: &mut S,
        files: &[(&str, &[u8])],
        plan: Plan,
    ) -> Result<(), Error<S::Error>> {
        let Plan { mut dirs, nodes, need, free } = plan;
        let cb = self.cluster_bytes();
        let first = |n: &Node| n.chain.first().copied().unwrap_or(0);

        // The files' bytes and the new directories' entries.
        let mut buf: Vec<u8> = Vec::new();
        for node in &nodes {
            if node.chain.is_empty() {
                continue;
            }
            buf.clear();
            buf.try_reserve(node.chain.len() * cb).map_err(no_memory)?;
            buf.resize(node.chain.len() * cb, 0);
            match node.file {
                Some(f) => buf[..files[f].1.len()].copy_from_slice(files[f].1),
                None => {
                    let parent = match node.parent {
                        Parent::Old(d) if dirs[d].dir.first == self.root => 0,
                        Parent::Old(d) => dirs[d].dir.first,
                        Parent::New(p) => first(&nodes[p]),
                    };
                    let me = first(node);
                    short_entry(&mut buf[0..SLOT], b".          ", true, me, 0);
                    short_entry(&mut buf[SLOT..2 * SLOT], b"..         ", true, parent, 0);
                    let mut e = 2 * SLOT;
                    for &c in &node.children {
                        e += entries_of(&mut buf[e..], &nodes[c], files, first(&nodes[c]));
                    }
                }
            }
            self.write_chain(s, &node.chain, &buf)?;
        }

        // Existing directories: the entries into their slots (added
        // clusters written now, the existing sectors last).
        let mut dirty_dirs: Vec<(usize, Vec<u8>)> = Vec::new();
        for (d, Touched { dir, children, added: ext }) in dirs.iter_mut().enumerate() {
            if children.is_empty() {
                continue;
            }
            let old_len = dir.bytes.len();
            let before = dir.bytes.clone();
            dir.bytes.try_reserve(ext.len() * cb).map_err(no_memory)?;
            dir.bytes.resize(old_len + ext.len() * cb, 0);
            let mut last_slot = 0;
            for &(c, slot) in children.iter() {
                let at = slot * SLOT;
                let n = entries_of(&mut dir.bytes[at..], &nodes[c], files, first(&nodes[c]));
                last_slot = slot + n / SLOT;
            }
            // Past the end marker the slot after the last one written
            // must say the directory ends there.
            if last_slot >= dir.end && last_slot < dir.slots() {
                dir.bytes[last_slot * SLOT] = 0;
            }
            if !ext.is_empty() {
                self.write_chain(s, ext, &dir.bytes[old_len..])?;
                // The directory's chain goes on into the added clusters.
                let tail = *dir.chain.last().unwrap_or(&dir.first);
                self.set(tail, ext[0]);
                for w in ext.windows(2) {
                    self.set(w[0], w[1]);
                }
                if let Some(&l) = ext.last() {
                    self.set(l, END);
                }
            }
            dirty_dirs.try_reserve(1).map_err(no_memory)?;
            dirty_dirs.push((d, before));
        }

        // The chains of the new nodes.
        for node in &nodes {
            for w in node.chain.windows(2) {
                self.set(w[0], w[1]);
            }
            if let Some(&l) = node.chain.last() {
                self.set(l, END);
            }
        }
        self.write_fat(s)?;

        // What links the new tree in: the existing directories' changed
        // sectors.
        for (d, before) in dirty_dirs {
            let dir = &dirs[d].dir;
            for (i, (now, was)) in
                dir.bytes[..before.len()].chunks(SECTOR).zip(before.chunks(SECTOR)).enumerate()
            {
                if now != was {
                    let cluster = dir.chain[i / self.per_cluster as usize];
                    let sector = self.sector_of(cluster) + (i % self.per_cluster as usize) as u64;
                    s.write(sector, now).map_err(Error::Io)?;
                }
            }
        }

        // FSInfo's free count and next free hint, if it is one.
        if self.fsinfo > 0 && self.fsinfo < self.reserved {
            let mut fi = [0u8; SECTOR];
            s.read(u64::from(self.fsinfo), &mut fi).map_err(Error::Io)?;
            if u32_at(&fi, 0) == 0x4161_5252 && u32_at(&fi, 484) == 0x6141_7272 {
                put32(&mut fi, 488, free - need);
                let next =
                    self.fat[2..].iter().position(|&e| e & MASK == 0).map_or(END, |i| i as u32 + 2);
                put32(&mut fi, 492, next);
                s.write(u64::from(self.fsinfo), &fi).map_err(Error::Io)?;
            }
        }
        Ok(())
    }

    fn set(&mut self, cluster: u32, value: u32) {
        if let Some(e) = self.fat.get_mut(cluster as usize) {
            *e = (*e & !MASK) | (value & MASK);
        }
    }

    /// Writes `bytes` into `chain`'s clusters, runs of neighbours at once.
    fn write_chain<S: Sectors>(
        &self,
        s: &mut S,
        chain: &[u32],
        bytes: &[u8],
    ) -> Result<(), Error<S::Error>> {
        let cb = self.cluster_bytes();
        let mut i = 0;
        while i < chain.len() {
            let mut j = i + 1;
            while j < chain.len() && chain[j] == chain[j - 1] + 1 && (j - i) * cb < 1 << 20 {
                j += 1;
            }
            s.write(self.sector_of(chain[i]), &bytes[i * cb..j * cb]).map_err(Error::Io)?;
            i = j;
        }
        Ok(())
    }

    /// Writes the FAT's sectors that changed into each copy (the active
    /// one only when mirroring is off).
    fn write_fat<S: Sectors>(&self, s: &mut S) -> Result<(), Error<S::Error>> {
        let per_sector = SECTOR / 4;
        let mut was = [0u8; SECTOR];
        let mut now = [0u8; SECTOR];
        let base = u64::from(self.reserved + self.active.unwrap_or(0) * self.fat_sectors);
        let sectors = self.fat.len().div_ceil(per_sector);
        for k in 0..sectors {
            s.read(base + k as u64, &mut was).map_err(Error::Io)?;
            now.copy_from_slice(&was);
            for (i, e) in self.fat[k * per_sector..((k + 1) * per_sector).min(self.fat.len())]
                .iter()
                .enumerate()
            {
                put32(&mut now, i * 4, *e);
            }
            if now == was {
                continue;
            }
            for copy in 0..self.fats {
                if self.active.is_some_and(|a| a != copy) {
                    continue;
                }
                let at = u64::from(self.reserved + copy * self.fat_sectors) + k as u64;
                s.write(at, &now).map_err(Error::Io)?;
            }
        }
        Ok(())
    }
}

/// The entries of `node` (named by its own short name) at the start of
/// `buf`: the bytes written.
fn entries_of(buf: &mut [u8], node: &Node, files: &[(&str, &[u8])], first: u32) -> usize {
    let size = node.file.map_or(0, |f| files[f].1.len() as u32);
    name_entries(buf, &node.name, &node.short, node.file.is_none(), first, size)
}

/// Gives `children` short names: their own when it is an 8.3 name, else
/// `G0000001`... (a long name before it), none taken twice in the
/// directory.
fn name_shorts<E>(
    nodes: &mut [Node],
    children: &[usize],
    mut taken: Vec<[u8; 11]>,
) -> Result<(), Error<E>> {
    let mut serial = 0u32;
    for &c in children {
        let short = match short_of(&nodes[c].name) {
            Some(s) => s,
            None => loop {
                serial += 1;
                let mut s = *b"G0000000   ";
                let mut v = serial;
                for i in (1..8).rev() {
                    s[i] = b"0123456789ABCDEF"[(v & 15) as usize];
                    v >>= 4;
                }
                if !taken.contains(&s) {
                    break s;
                }
            },
        };
        taken.try_reserve(1).map_err(no_memory)?;
        taken.push(short);
        nodes[c].short = short;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fat32;
    use std::collections::BTreeMap;
    use std::vec;

    struct Image(Vec<u8>);

    impl Sectors for Image {
        type Error = ();
        fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), ()> {
            let at = sector as usize * SECTOR;
            buf.copy_from_slice(self.0.get(at..at + buf.len()).ok_or(())?);
            Ok(())
        }
        fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), ()> {
            let at = sector as usize * SECTOR;
            self.0.get_mut(at..at + data.len()).ok_or(())?.copy_from_slice(data);
            Ok(())
        }
    }

    const SECTORS: u64 = 140_000;

    /// A volume another system made: gala's own writer, with Windows'
    /// boot manager's path in it.
    fn theirs(files: &[(&str, &[u8])]) -> Image {
        let mut image = vec![0u8; SECTORS as usize * SECTOR];
        let v = fat32::Volume { sectors: SECTORS, hidden: 2048, id: 1, label: *b"SYSTEM     " };
        fat32::write(&v, files, |s, b| {
            image[s as usize * SECTOR..s as usize * SECTOR + b.len()].copy_from_slice(b);
            Ok::<(), ()>(())
        })
        .unwrap();
        Image(image)
    }

    fn add(image: &mut Image, files: &[(&str, &[u8])]) -> Result<(), Error<()>> {
        let mut v = Volume::open(image, SECTORS)?;
        let plan = v.plan(image, files)?;
        v.commit(image, files, plan)
    }

    #[test]
    fn files_are_added_beside_what_is_there() {
        let bootmgr = vec![0x4du8; 3000];
        let mut image = theirs(&[
            ("EFI/Microsoft/Boot/bootmgfw.efi", &bootmgr),
            ("EFI/Microsoft/Boot/BCD", b"bcd"),
        ]);
        let big: Vec<u8> = (0..70_000u32).map(|i| (i * 7) as u8).collect();
        let ours: [(&str, &[u8]); 4] = [
            ("EFI/BOOT/BOOTX64.EFI", b"limine"),
            ("boot/kernel", &big),
            ("boot/limine/limine.conf", b"timeout: 0\n"),
            ("boot/empty", b""),
        ];
        let free_before = Volume::open(&mut image, SECTORS).unwrap().free();
        add(&mut image, &ours).unwrap();
        let back = fat32::tests::read(&image.0);
        assert_eq!(back["EFI/Microsoft/Boot/bootmgfw.efi"], bootmgr);
        assert_eq!(back["EFI/Microsoft/Boot/BCD"], b"bcd");
        for (path, data) in ours {
            assert_eq!(back.get(path).map(Vec::as_slice), Some(data), "{path}");
        }
        assert_eq!(back.len(), 6);
        // The clusters taken: 137 of the kernel, one of BOOTX64.EFI and of
        // limine.conf, a directory each for BOOT, boot and limine.
        let v = Volume::open(&mut image, SECTORS).unwrap();
        assert_eq!(free_before - v.free(), 137 + 2 + 3);
        // FSInfo says so.
        assert_eq!(u32_at(&image.0, SECTOR + 488), v.free());
        // The FAT's copies agree.
        let fat = v.fat_sectors as usize * SECTOR;
        let at = v.reserved as usize * SECTOR;
        assert_eq!(image.0[at..at + fat], image.0[at + fat..at + 2 * fat]);
    }

    #[test]
    fn a_path_that_is_there_is_refused_and_nothing_written() {
        let mut image = theirs(&[("EFI/BOOT/BOOTX64.EFI", b"theirs"), ("boot", b"a file")]);
        let before = image.0.clone();
        let err = add(&mut image, &[("efi/boot/bootx64.efi", b"ours")]).unwrap_err();
        assert_eq!(err, Error::Exists(String::from("efi/boot/bootx64.efi")));
        let err = add(&mut image, &[("boot/kernel", b"ours")]).unwrap_err();
        assert_eq!(err, Error::Exists(String::from("boot")));
        assert!(image.0 == before);
        // Lookups say what is there.
        let v = Volume::open(&mut image, SECTORS).unwrap();
        assert_eq!(v.lookup(&mut image, "EFI/BOOT/BOOTX64.EFI"), Ok(Some(false)));
        assert_eq!(v.lookup(&mut image, "efi/boot"), Ok(Some(true)));
        assert_eq!(v.lookup(&mut image, "EFI/gala/BOOTX64.EFI"), Ok(None));
        assert_eq!(v.lookup(&mut image, "boot/kernel"), Ok(None));
    }

    #[test]
    fn a_full_directory_grows_and_a_full_volume_is_refused() {
        // The root with 46 entries in its 3 clusters of 16 slots: a long
        // name's 3 slots need a fourth.
        let names: Vec<std::string::String> = (0..46).map(|i| std::format!("F{i}.TXT")).collect();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
        let mut image = theirs(&files);
        add(&mut image, &[("a-long-name-for-a-file.bin", b"long")]).unwrap();
        let back = fat32::tests::read(&image.0);
        assert_eq!(back["a-long-name-for-a-file.bin"], b"long");
        assert_eq!(back.len(), 47);

        let mut image = theirs(&[("x", b"x")]);
        let v = Volume::open(&mut image, SECTORS).unwrap();
        let huge = vec![0u8; (v.free() as usize + 1) * SECTOR];
        let before = image.0.clone();
        match add(&mut image, &[("huge", &huge)]) {
            Err(Error::Full { free, need }) => {
                assert_eq!(free, u64::from(v.free()) * 512);
                assert_eq!(need, free + 512);
            }
            other => panic!("{other:?}"),
        }
        assert!(image.0 == before);
    }

    #[test]
    fn fat16_and_damage_are_refused() {
        let mut image = theirs(&[]);
        image.0[17] = 0x00;
        image.0[18] = 0x02; // RootEntCnt 512: FAT12/16
        assert!(matches!(Volume::open(&mut image, SECTORS), Err(Error::NotFat32(_))));
        let mut image = theirs(&[]);
        image.0[510] = 0;
        assert!(matches!(Volume::open(&mut image, SECTORS), Err(Error::NotFat32(_))));
        let mut image = theirs(&[]);
        assert!(matches!(Volume::open(&mut image, SECTORS - 1), Err(Error::NotFat32(_))));
    }

    /// A volume mkfs.fat made, with files mcopy put there (where the host
    /// has dosfstools and mtools): gala's files added, then fsck.fat finds
    /// nothing wrong and mtools reads every file back.
    #[test]
    fn a_volume_mkfs_made_takes_files_fsck_and_mtools_agree() {
        let has = |p: &str| std::process::Command::new(p).arg("--help").output().is_ok();
        if !has("mkfs.fat") || !has("fsck.fat") || !has("mcopy") {
            return;
        }
        let dir = std::env::temp_dir().join(std::format!("setup-fatadd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("esp.img");
        std::fs::write(&path, vec![0u8; 100 << 20]).unwrap();
        let ok = std::process::Command::new("mkfs.fat")
            .args(["-F", "32", "-n", "SYSTEM"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(ok.status.success());
        let theirs = dir.join("bootmgfw.efi");
        std::fs::write(&theirs, vec![0x4du8; 5000]).unwrap();
        for d in ["::/EFI", "::/EFI/Microsoft", "::/EFI/Microsoft/Boot"] {
            let o = std::process::Command::new("mmd").arg("-i").arg(&path).arg(d).output().unwrap();
            assert!(o.status.success());
        }
        let o = std::process::Command::new("mcopy")
            .arg("-i")
            .arg(&path)
            .arg(&theirs)
            .arg("::/EFI/Microsoft/Boot/bootmgfw.efi")
            .output()
            .unwrap();
        assert!(o.status.success());
        let mut image = Image(std::fs::read(&path).unwrap());
        let sectors = (image.0.len() / SECTOR) as u64;
        let big: Vec<u8> = (0..300_000u32).map(|i| (i * 13) as u8).collect();
        let ours: [(&str, &[u8]); 3] = [
            ("EFI/BOOT/BOOTX64.EFI", b"limine"),
            ("boot/kernel", &big),
            ("boot/limine/limine.conf", b"timeout: 0\n"),
        ];
        let mut v = Volume::open(&mut image, sectors).unwrap();
        let plan = v.plan(&mut image, &ours).unwrap();
        v.commit(&mut image, &ours, plan).unwrap();
        std::fs::write(&path, &image.0).unwrap();
        let fsck = std::process::Command::new("fsck.fat").arg("-n").arg(&path).output().unwrap();
        assert!(
            fsck.status.success(),
            "{}{}",
            std::string::String::from_utf8_lossy(&fsck.stdout),
            std::string::String::from_utf8_lossy(&fsck.stderr)
        );
        let theirs_bytes = vec![0x4du8; 5000];
        let mut want: BTreeMap<&str, &[u8]> = ours.iter().copied().collect();
        want.insert("EFI/Microsoft/Boot/bootmgfw.efi", &theirs_bytes);
        for (name, data) in want {
            let out = std::process::Command::new("mtype")
                .arg("-i")
                .arg(&path)
                .arg(std::format!("::/{name}"))
                .output()
                .unwrap();
            assert!(out.status.success(), "{name}");
            assert_eq!(out.stdout, data, "{name}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
