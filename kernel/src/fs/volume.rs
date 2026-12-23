//! The change log on a disk (D2): what keeps C: across reboots. Sector 0
//! is the superblock; the rest is two areas of equal size, one of them
//! active. The active area holds the log (`fs::log` records of the
//! superblock's generation) from its start. Appending writes the new
//! records after the last one and flushes the device before the call
//! returns. When an area is full, a snapshot of the changes (`RamFs::
//! snapshot`) is written to the other area with the next generation, the
//! device flushed, and only then the superblock switched: a crash at any
//! point leaves one complete log. A record that does not check out ends
//! the log (a torn last write is lost, nothing before it).
//!
//! Superblock: `GALAFS\0\x01`, version (u32), active area (u32),
//! generation (u64), the disk's sectors (u64), CRC-32 of the above.
//! Version 2 keeps the last CRASH_SECTORS sectors out of the areas for the
//! crash record (`crate::crash`). Version 3 (new volumes, D4: a
//! disk-backed C:) makes the two areas small (`area_sectors_of`) and gives
//! the rest of the disk, from the next 4 KiB boundary to the crash area,
//! to a data area of 4 KiB clusters that hold files' pages (`data_area`;
//! the log's Clusters records say which page is in which cluster). Version
//! 1 and 2 volumes (no data area: files' contents are in the log) are still
//! read as they are (ARCHITECTURE invariant 3).
//!
//! A version 3 volume keeps a copy of the superblock in the sector after
//! the second area (`copy_sector`; the data area starts at the next 4 KiB
//! boundary, so that sector is never data). Each superblock is written to
//! sector 0, flushed, then to the copy: a torn or lost sector 0 is mounted
//! from the copy and written back. The geometry follows the size the
//! superblock records, not the device's: a disk that grew keeps its
//! volume as it was made.
//!
//! **Mounting never formats.** A disk with nothing of gala's magic in
//! sector 0 or the copy is `NotAVolume`, and a gala volume this kernel
//! must not mount (damaged with no good copy, a newer layout, a disk now
//! smaller than the volume) is `Refused`: either way nothing is written.
//! `format` makes a volume, on an explicit request only (`nt::persist`:
//! the installer's C: partition, or a blank disk). Kernels from before
//! this rule formatted any disk whose superblock failed a check,
//! including a version 3 disk under a kernel from before version 3.
//!
//! The rollback floor (R8, ARCHITECTURE "Chain of trust" step 6) is a block
//! of its own at byte 64 of the superblock's sector, with its own magic,
//! version and CRC (so the volume's layout version stays 2 and kernels
//! before it still mount the disk): `GALAFLOR`, version (u32, 1), length
//! (u32, 32), the floor (u64), the highest release seen (u64), CRC-32 of
//! those 32 bytes. A later version keeps these fields first and may be
//! longer (its CRC after its length). Missing or damaged reads as 0.
//! Every superblock this code writes carries it.

use super::log::{self, Decoded, NoMemory, Op};
use crate::mm::heap::TryVec;
use alloc::vec::Vec;

pub const SECTOR: usize = 512;
/// The superblock's magic; its last byte is the volume format's version
/// (1), so another version is not taken for this format (ARCHITECTURE
/// invariant 3).
const MAGIC: &[u8; 8] = b"GALAFS\0\x01";
/// The layout's version: 3 since the data area. Mounting reads 1 and 2
/// too.
const VERSION: u32 = 3;
/// Sectors per cluster of the data area (4 KiB clusters).
pub const CLUSTER_SECTORS: u64 = 8;
/// A version 3 log area: 1/32 of the disk, between 1 MiB and 256 MiB
/// (a quarter of the disk on disks too small for that).
const MIN_AREA: u64 = 2048;
const MAX_AREA: u64 = 512 * 1024;
/// Sectors kept at the end of a version 2 disk for the crash record.
pub const CRASH_SECTORS: u64 = 16;
/// How much of an area mounting reads at a time.
const CHUNK: usize = 64 * 1024;
/// The rollback floor's block in the superblock's sector (see above).
const FLOOR_AT: usize = 64;
const FLOOR_MAGIC: &[u8; 8] = b"GALAFLOR";
const FLOOR_VERSION: u32 = 1;
const FLOOR_LEN: usize = 32;

/// The rollback floor kept on the volume (R8 step 6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Floor {
    /// The oldest release that may run on this disk.
    pub floor: u64,
    /// The highest release that has booted on it.
    pub highest: u64,
}

impl Floor {
    fn write(&self, s: &mut [u8; SECTOR]) {
        let b = &mut s[FLOOR_AT..FLOOR_AT + FLOOR_LEN + 4];
        b[0..8].copy_from_slice(FLOOR_MAGIC);
        b[8..12].copy_from_slice(&FLOOR_VERSION.to_le_bytes());
        b[12..16].copy_from_slice(&(FLOOR_LEN as u32).to_le_bytes());
        b[16..24].copy_from_slice(&self.floor.to_le_bytes());
        b[24..32].copy_from_slice(&self.highest.to_le_bytes());
        let crc = log::crc32(0, &b[..FLOOR_LEN]);
        b[32..36].copy_from_slice(&crc.to_le_bytes());
    }

    /// The block in sector `s`, or the default (0) when there is none or
    /// it does not check out. A later version keeps these fields first and
    /// may be longer (its CRC-32 follows its `length` bytes), so this
    /// version still reads its floor.
    fn read(s: &[u8; SECTOR]) -> Floor {
        let b = &s[FLOOR_AT..];
        let u32_at = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let u64_at = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]));
        let len = u32_at(12) as usize;
        if &b[0..8] != FLOOR_MAGIC
            || u32_at(8) < FLOOR_VERSION
            || len < FLOOR_LEN
            || len + 4 > b.len()
            || u32_at(len) != log::crc32(0, &b[..len])
        {
            return Floor::default();
        }
        Floor { floor: u64_at(16), highest: u64_at(24) }
    }
}

/// A transfer the disk failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoError;

/// A disk, in sectors.
pub trait Blocks {
    fn sectors(&self) -> u64;
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), IoError>;
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), IoError>;
    fn flush(&mut self) -> Result<(), IoError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeError {
    /// The disk failed a transfer.
    Io,
    NoMemory,
    /// The changes do not fit in an area even as a snapshot.
    Full,
    /// Too small to hold a volume.
    TooSmall,
    /// Neither sector 0 nor the superblock's copy holds a gala volume
    /// (nothing of gala's magic): a disk to format only when asked
    /// (`format`).
    NotAVolume,
    /// A gala volume this kernel must not mount: nothing was written.
    Refused(Refusal),
}

/// Why a gala volume is not mounted (`VolumeError::Refused`). The disk is
/// left as it is: **a disk is never formatted except on an explicit
/// request** (`Volume::format`), whatever its superblock says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The superblock has gala's magic but does not check out (its CRC),
    /// and has no copy that does.
    Damaged,
    /// A layout version newer than this kernel's (a newer release made
    /// the volume; this one would misread it).
    Newer(u32),
    /// The disk is smaller than the volume it holds: its areas or data
    /// would run past the disk's end.
    Shrunk { recorded: u64, now: u64 },
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Refusal::Damaged => {
                write!(f, "its superblock and the superblock's copy do not check out")
            }
            Refusal::Newer(v) => write!(
                f,
                "it is of layout version {v}, newer than this kernel's {VERSION} (a newer \
                 release made it)"
            ),
            Refusal::Shrunk { recorded, now } => write!(
                f,
                "the disk has {now} sectors, fewer than the {recorded} the volume was made on"
            ),
        }
    }
}

/// What mounting found besides the log, for the mount's report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Found {
    /// Sector 0 did not check out (this) and the volume was mounted from
    /// the superblock's copy, which was written back to sector 0.
    pub recovered: Option<Refusal>,
    /// The copy was missing or older and was written again.
    pub copy_rewritten: bool,
    /// The disk is larger than the volume (its sectors now): the volume
    /// keeps the size it was made on, the rest is not used.
    pub grown: Option<u64>,
    /// A repair above could not be written (a read-only device, or a
    /// failed write): the next superblock written repairs both.
    pub repair_failed: bool,
}

impl From<NoMemory> for VolumeError {
    fn from(_: NoMemory) -> Self {
        VolumeError::NoMemory
    }
}

pub struct Volume<B: Blocks> {
    dev: B,
    /// The layout version found or made (1, 2 or 3).
    version: u32,
    /// The volume's size in sectors, as its superblock records it: the
    /// geometry (areas, data area, crash area) follows it, not the
    /// device's size, so a disk that grew keeps its volume as it was.
    sectors: u64,
    area: u32,
    generation: u64,
    area_sectors: u64,
    /// Bytes of log in the active area.
    tail: u64,
    /// The log's last partial sector (tail % SECTOR bytes of it).
    last: [u8; SECTOR],
    /// The rollback floor (R8).
    floor: Floor,
    /// Where records are encoded on their way to the disk, reserved once
    /// (`reserve`) so that appending needs no memory: a sync that writes
    /// what lets memory go must not fail for lack of it.
    scratch: Vec<u8>,
    /// How the log ended when it was mounted.
    log_end: LogEnd,
    /// What mounting found (`found`).
    found: Found,
    /// The last superblock written did not reach its copy.
    copy_failed: bool,
}

/// Records are written to the disk as soon as this much is encoded (whole
/// sectors; the rest waits for the next record).
const STREAM: usize = CHUNK;
/// What `reserve` keeps for encoding: a flush's worth, plus the largest
/// record of an ordinary path (a Clusters record of 4096 runs or a 64
/// KiB Write, with a path of 32 K units and headers), plus a sector of
/// the last partial one and the zeroed sector that may follow the log. A
/// record of a longer path grows the buffer (fallibly: a sync short of
/// memory fails and is tried again).
pub const SCRATCH: usize = STREAM + 160 * 1024 + 2 * SECTOR;

/// How the active area's log ended when it was read (`log_end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogEnd {
    /// At zeros, or at bytes of another generation (an older log), or
    /// at the area's end: where a log ends.
    Clean,
    /// At a record of this generation that does not check out (a torn
    /// last write, damage, or a record of a newer format), or whose
    /// length runs past the area: `at` bytes into the area. What
    /// follows is not read; the next append overwrites it.
    Damaged { at: u64 },
}

/// What mounting found.
#[derive(Debug, PartialEq, Eq)]
pub enum Mounted {
    /// No volume was there and an empty one was made (`format`, on an
    /// explicit request).
    Formatted,
    /// The log's records, to replay in order.
    Log(Vec<Op>),
}

/// The fields of a superblock that checks out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Super {
    version: u32,
    area: u32,
    generation: u64,
    sectors: u64,
}

/// What sector `s` holds: a superblock, or why not (None: no gala magic).
fn parse_super(s: &[u8; SECTOR]) -> Result<Super, Option<Refusal>> {
    if !s.starts_with(&MAGIC[..7]) {
        return Err(None);
    }
    let found = u32::from_le_bytes([s[8], s[9], s[10], s[11]]);
    if s[7] != MAGIC[7] || found > VERSION {
        // A newer format (the magic's last byte) or layout.
        return Err(Some(Refusal::Newer(found.max(u32::from(s[7])))));
    }
    let crc = u32::from_le_bytes([s[32], s[33], s[34], s[35]]);
    if found == 0 || crc != log::crc32(0, &s[..32]) {
        return Err(Some(Refusal::Damaged));
    }
    Ok(Super {
        version: found,
        area: u32::from_le_bytes([s[12], s[13], s[14], s[15]]) & 1,
        generation: u64::from_le_bytes(s[16..24].try_into().unwrap_or([0; 8])),
        sectors: u64::from_le_bytes(s[24..32].try_into().unwrap_or([0; 8])),
    })
}

fn io<T>(r: Result<T, IoError>) -> Result<T, VolumeError> {
    r.map_err(|IoError| VolumeError::Io)
}

impl<B: Blocks> Volume<B> {
    fn area_start(&self, area: u32) -> u64 {
        1 + u64::from(area) * self.area_sectors
    }

    fn superblock(&self) -> [u8; SECTOR] {
        let mut s = [0u8; SECTOR];
        s[0..8].copy_from_slice(MAGIC);
        s[8..12].copy_from_slice(&self.version.to_le_bytes());
        s[12..16].copy_from_slice(&self.area.to_le_bytes());
        s[16..24].copy_from_slice(&self.generation.to_le_bytes());
        s[24..32].copy_from_slice(&self.sectors.to_le_bytes());
        let crc = log::crc32(0, &s[..32]);
        s[32..36].copy_from_slice(&crc.to_le_bytes());
        self.floor.write(&mut s);
        s
    }

    /// Where the superblock's copy is on a layout 3 volume of `sectors`:
    /// the sector after the second area, which the data area (from the
    /// next 4 KiB boundary: the areas end on an odd sector) never uses.
    /// Older layouts have no copy.
    fn copy_sector(version: u32, sectors: u64) -> Option<u64> {
        (version >= 3).then(|| 1 + 2 * Self::area_sectors_of(3, sectors))
    }

    /// The smallest disk a volume can be on.
    fn too_small(sectors: u64) -> bool {
        sectors < 1 + 2 * 8 + CRASH_SECTORS
    }

    /// Mounts the volume on `dev`: its log's records, to replay in order.
    /// Never writes the disk except to repair one superblock from the
    /// other: a disk holding no gala volume is `NotAVolume` (formatted
    /// only by `format`, on an explicit request), and a gala volume this
    /// kernel cannot mount is `Refused`, untouched. A torn or damaged
    /// sector 0 is recovered from the copy (layout 3); a disk larger than
    /// its volume keeps the volume's size.
    pub fn mount(mut dev: B) -> Result<(Self, Mounted), VolumeError> {
        let now = dev.sectors();
        if Self::too_small(now) {
            return Err(VolumeError::TooSmall);
        }
        let mut s = [0u8; SECTOR];
        io(dev.read(0, &mut s))?;
        let mut found = Found::default();
        let (sb, sector) = match parse_super(&s) {
            Ok(sb) => (sb, s),
            // A newer volume is never read through an older copy.
            Err(Some(newer @ Refusal::Newer(_))) => {
                return Err(VolumeError::Refused(newer));
            }
            Err(why) => {
                // The copy where a volume of this disk's size keeps it.
                let mut c = [0u8; SECTOR];
                let at = Self::copy_sector(VERSION, now).filter(|&at| at < now);
                let copy = match at {
                    Some(at) => {
                        io(dev.read(at, &mut c))?;
                        parse_super(&c).ok().filter(|sb| {
                            Self::copy_sector(sb.version, sb.sectors) == Some(at)
                                && sb.sectors <= now
                        })
                    }
                    None => None,
                };
                match copy {
                    Some(sb) => {
                        // Repaired where the disk takes writes (a
                        // read-only reader mounts all the same).
                        found.repair_failed = dev.write(0, &c).and_then(|()| dev.flush()).is_err();
                        found.recovered = Some(why.unwrap_or(Refusal::Damaged));
                        (sb, c)
                    }
                    None => {
                        return Err(match why {
                            Some(why) => VolumeError::Refused(why),
                            None => VolumeError::NotAVolume,
                        });
                    }
                }
            }
        };
        if sb.sectors > now || Self::too_small(sb.sectors) {
            return Err(VolumeError::Refused(Refusal::Shrunk { recorded: sb.sectors, now }));
        }
        if sb.sectors < now {
            found.grown = Some(now);
        }
        let mut v = Volume {
            dev,
            version: sb.version,
            sectors: sb.sectors,
            area: sb.area,
            generation: sb.generation,
            area_sectors: Self::area_sectors_of(sb.version, sb.sectors),
            tail: 0,
            last: [0; SECTOR],
            floor: Floor::read(&sector),
            scratch: Vec::new(),
            log_end: LogEnd::Clean,
            found,
            copy_failed: false,
        };
        // The copy says what sector 0 says, or a torn write of sector 0
        // later could fall back on an older state whose area has since
        // been reused.
        if let Some(at) = Self::copy_sector(v.version, v.sectors) {
            let mut c = [0u8; SECTOR];
            io(v.dev.read(at, &mut c))?;
            if c != sector {
                let written = v.dev.write(at, &sector).and_then(|()| v.dev.flush());
                v.found.copy_rewritten = written.is_ok();
                v.found.repair_failed |= written.is_err();
            }
        }
        let ops = v.read_log()?;
        Ok((v, Mounted::Log(ops)))
    }

    /// Makes an empty volume (layout 3) on `dev`, whatever it holds: only
    /// on an explicit request (a disk the installer partitioned for
    /// gala's C:, a blank disk: `nt::persist`; `cargo xtask` laying out a
    /// test image). The first sector of each area is zeroed, so nothing a
    /// disk held before reads as a record.
    pub fn format(mut dev: B) -> Result<Self, VolumeError> {
        let sectors = dev.sectors();
        if Self::too_small(sectors) {
            return Err(VolumeError::TooSmall);
        }
        let area_sectors = Self::area_sectors_of(VERSION, sectors);
        io(dev.write(1, &[0; SECTOR]))?;
        io(dev.write(1 + area_sectors, &[0; SECTOR]))?;
        let mut v = Volume {
            dev,
            version: VERSION,
            sectors,
            area: 0,
            generation: 1,
            area_sectors,
            tail: 0,
            last: [0; SECTOR],
            floor: Floor::default(),
            scratch: Vec::new(),
            log_end: LogEnd::Clean,
            found: Found::default(),
            copy_failed: false,
        };
        v.write_superblock()?;
        Ok(v)
    }

    /// Writes the superblock (with the floor) to sector 0, flushes, then
    /// to its copy (layout 3), and flushes: a write of sector 0 cut short
    /// leaves the copy as it was, which describes a complete log (the
    /// area a compaction left is not reused before the next superblock).
    /// An error is sector 0's; a copy the disk failed to take is noted
    /// (`copy_failed`) and written again with the next superblock, or by
    /// the next mount.
    fn write_superblock(&mut self) -> Result<(), VolumeError> {
        let sb = self.superblock();
        io(self.dev.write(0, &sb))?;
        io(self.dev.flush())?;
        if let Some(at) = Self::copy_sector(self.version, self.sectors) {
            let copied = io(self.dev.write(at, &sb)).and_then(|()| io(self.dev.flush()));
            self.copy_failed = copied.is_err();
        }
        Ok(())
    }

    /// Whether the last superblock written did not reach its copy.
    pub fn copy_failed(&self) -> bool {
        self.copy_failed
    }

    /// What mounting found besides the log.
    pub fn found(&self) -> Found {
        self.found
    }

    /// The rollback floor on `dev` (R8), read without mounting: from
    /// sector 0, or the superblock's copy where a volume of this size
    /// keeps it; the default (0) with neither. For a volume `mount`
    /// refuses, whose floor still holds (a newer release's disk).
    pub fn floor_on(dev: &mut B) -> Floor {
        let mut s = [0u8; SECTOR];
        let mut floor = Floor::default();
        if dev.read(0, &mut s).is_ok() {
            floor = Floor::read(&s);
        }
        if floor == Floor::default()
            && let Some(at) =
                Self::copy_sector(VERSION, dev.sectors()).filter(|&at| at < dev.sectors())
            && dev.read(at, &mut s).is_ok()
        {
            floor = Floor::read(&s);
        }
        floor
    }

    /// Each area's sectors in layout `version` on a disk of `sectors`.
    fn area_sectors_of(version: u32, sectors: u64) -> u64 {
        match version {
            1 => (sectors - 1) / 2,
            2 => (sectors - 1 - CRASH_SECTORS) / 2,
            _ => {
                let usable = sectors - 1 - CRASH_SECTORS;
                let area = (usable / 32).clamp(MIN_AREA, MAX_AREA);
                if 4 * area > usable { usable / 4 } else { area }
            }
        }
    }

    /// The data area (version 3): its first sector (4 KiB aligned) and its
    /// clusters.
    pub fn data_area(&self) -> Option<(u64, u32)> {
        if self.version < 3 {
            return None;
        }
        let first = (1 + 2 * self.area_sectors).next_multiple_of(CLUSTER_SECTORS);
        let end = self.sectors - CRASH_SECTORS;
        let clusters = end.saturating_sub(first) / CLUSTER_SECTORS;
        (clusters > 0).then(|| (first, u32::try_from(clusters).unwrap_or(u32::MAX)))
    }

    /// The crash record's sectors (first, count): version 2 volumes only.
    pub fn crash_area(&self) -> Option<(u64, u64)> {
        (self.version >= 2).then(|| (self.sectors - CRASH_SECTORS, CRASH_SECTORS))
    }

    /// Reads the active area's records, leaving `tail` after the last and
    /// `log_end` saying how the log ended. The area is read in whole
    /// sectors from `base`, which stays a sector boundary: what has been
    /// used is dropped only up to the sector the next record starts in,
    /// so the tail's partial sector is always in `buf` at the end.
    fn read_log(&mut self) -> Result<Vec<Op>, VolumeError> {
        let area_bytes = self.area_sectors * SECTOR as u64;
        let start = self.area_start(self.area);
        let mut ops = Vec::new();
        // Whole sectors of the area from `base` on; the next record at
        // `at` in it.
        let mut buf: Vec<u8> = Vec::new();
        let mut base = 0u64;
        let mut at = 0usize;
        self.log_end = loop {
            match log::decode(&buf[at..], self.generation) {
                Decoded::Record(op, n) => {
                    ops.try_push(op).map_err(|_| VolumeError::NoMemory)?;
                    at += n;
                }
                Decoded::Need(n) => {
                    let pos = base + at as u64;
                    if pos >= area_bytes {
                        break LogEnd::Clean;
                    }
                    if pos + n as u64 > area_bytes {
                        // Not even a header fits (the area's last bytes,
                        // zeros), or a record runs past the area's end:
                        // no record that append wrote can.
                        let head = &buf[at..];
                        break if n == log::HEADER && head.iter().all(|&b| b == 0) {
                            LogEnd::Clean
                        } else {
                            LogEnd::Damaged { at: pos }
                        };
                    }
                    // Drop what was used, up to the sector `pos` is in,
                    // then read more whole sectors.
                    let keep = (pos - pos % SECTOR as u64 - base) as usize;
                    buf.drain(..keep);
                    base += keep as u64;
                    at -= keep;
                    let have = base + buf.len() as u64;
                    let want = (n.max(CHUNK) as u64).min(area_bytes - have) as usize;
                    let want = want.next_multiple_of(SECTOR);
                    let old = buf.len();
                    buf.try_reserve_exact(want).map_err(|_| VolumeError::NoMemory)?;
                    buf.resize(old + want, 0);
                    let sector = start + have / SECTOR as u64;
                    io(self.dev.read(sector, &mut buf[old..]))?;
                }
                Decoded::End => {
                    let pos = base + at as u64;
                    break if log::of_generation(&buf[at..], self.generation) {
                        LogEnd::Damaged { at: pos }
                    } else {
                        LogEnd::Clean
                    };
                }
                Decoded::NoMemory => return Err(VolumeError::NoMemory),
            }
        };
        self.tail = base + at as u64;
        let partial = (self.tail % SECTOR as u64) as usize;
        self.last = [0; SECTOR];
        self.last[..partial].copy_from_slice(&buf[at - partial..at]);
        Ok(ops)
    }

    /// Appends `ops` to the log and flushes; Full if the area cannot take
    /// them (then `compact`).
    pub fn append(&mut self, ops: &[Op]) -> Result<(), VolumeError> {
        if ops.is_empty() {
            return Ok(());
        }
        let mut buf = core::mem::take(&mut self.scratch);
        let generation = self.generation;
        let area_bytes = self.area_sectors * SECTOR as u64;
        let r = Self::encoded_len(&mut buf, ops, generation).and_then(|len| {
            if self.tail + len > area_bytes {
                return Err(VolumeError::Full);
            }
            self.stream(self.area, &mut buf, ops, generation)?;
            io(self.dev.flush())
        });
        buf.clear();
        self.scratch = buf;
        r
    }

    /// Reserves the memory appending encodes records in (at mount), so
    /// that `append` and `compact` need none for records up to `SCRATCH`.
    pub fn reserve(&mut self) -> Result<(), VolumeError> {
        let more = SCRATCH.saturating_sub(self.scratch.len());
        self.scratch.try_reserve_exact(more).map_err(|_| VolumeError::NoMemory)
    }

    /// The bytes `ops` take in the log, encoded one at a time in `buf`
    /// (left empty).
    fn encoded_len(buf: &mut Vec<u8>, ops: &[Op], generation: u64) -> Result<u64, VolumeError> {
        let mut len = 0u64;
        for op in ops {
            buf.clear();
            op.encode(generation, buf)?;
            len += buf.len() as u64;
        }
        buf.clear();
        Ok(len)
    }

    /// Writes `ops` at the tail of area `area`, encoded into `buf` a few
    /// at a time: whole sectors go to the disk once `STREAM` bytes wait
    /// (the partial last sector is rewritten with what it held, then
    /// with what follows), the rest at the end.
    fn stream(
        &mut self,
        area: u32,
        buf: &mut Vec<u8>,
        ops: &[Op],
        generation: u64,
    ) -> Result<(), VolumeError> {
        let partial = (self.tail % SECTOR as u64) as usize;
        buf.clear();
        buf.try_extend_from_slice(&self.last[..partial]).map_err(|_| VolumeError::NoMemory)?;
        // Where buf[0] goes.
        let mut sector = self.area_start(area) + self.tail / SECTOR as u64;
        let mut added = 0u64;
        for op in ops {
            let before = buf.len();
            op.encode(generation, buf)?;
            added += (buf.len() - before) as u64;
            if buf.len() >= STREAM {
                let whole = buf.len() / SECTOR * SECTOR;
                self.write_sectors(sector, &buf[..whole])?;
                sector += (whole / SECTOR) as u64;
                buf.drain(..whole);
            }
        }
        let end = buf.len();
        let mut padded = end.next_multiple_of(SECTOR);
        // The bytes after the last record must not read as a record of
        // this generation (a volume formatted over an older one of the
        // same generation, or a compaction's area): the zeros after it
        // in its sector end the log, and when it ends on a sector
        // boundary so does a zeroed next sector.
        if padded == end && self.tail + added < self.area_sectors * SECTOR as u64 {
            padded += SECTOR;
        }
        buf.try_reserve(padded - end).map_err(|_| VolumeError::NoMemory)?;
        buf.resize(padded, 0);
        if padded > 0 {
            self.write_sectors(sector, buf)?;
        }
        self.tail += added;
        let now_partial = (self.tail % SECTOR as u64) as usize;
        self.last = [0; SECTOR];
        let last_start = end - now_partial;
        self.last[..now_partial].copy_from_slice(&buf[last_start..end]);
        buf.clear();
        Ok(())
    }

    /// Writes whole sectors from `sector` on, in pieces the device takes.
    fn write_sectors(&mut self, sector: u64, bytes: &[u8]) -> Result<(), VolumeError> {
        for (i, piece) in bytes.chunks(CHUNK).enumerate() {
            io(self.dev.write(sector + (i * CHUNK / SECTOR) as u64, piece))?;
        }
        Ok(())
    }

    /// Replaces the log by `snapshot` in the other area (see the module
    /// comment).
    pub fn compact(&mut self, snapshot: &[Op]) -> Result<(), VolumeError> {
        let generation = self.generation + 1;
        let mut buf = core::mem::take(&mut self.scratch);
        let len = Self::encoded_len(&mut buf, snapshot, generation);
        let area_bytes = self.area_sectors * SECTOR as u64;
        // Room for the end marker below.
        let fits = len.map(|len| len + SECTOR as u64 <= area_bytes);
        if fits != Ok(true) {
            self.scratch = buf;
            return Err(fits.err().unwrap_or(VolumeError::Full));
        }
        let (old_area, old_tail, old_last) = (self.area, self.tail, self.last);
        let new_area = self.area ^ 1;
        self.tail = 0;
        self.last = [0; SECTOR];
        let streamed = self.stream(new_area, &mut buf, snapshot, generation);
        buf.clear();
        self.scratch = buf;
        // (`stream` ends the new log with zeros.)
        let written = streamed.and_then(|()| io(self.dev.flush()));
        if let Err(e) = written {
            (self.area, self.tail, self.last) = (old_area, old_tail, old_last);
            return Err(e);
        }
        self.area = new_area;
        self.generation = generation;
        self.write_superblock()
    }

    /// The rollback floor kept on the volume.
    pub fn floor(&self) -> Floor {
        self.floor
    }

    /// Records `floor` (only ever raised: each field takes the higher of
    /// the stored and the given value) in the superblock and flushes.
    pub fn raise_floor(&mut self, floor: Floor) -> Result<Floor, VolumeError> {
        let new = Floor {
            floor: self.floor.floor.max(floor.floor),
            highest: self.floor.highest.max(floor.highest),
        };
        if new == self.floor {
            return Ok(new);
        }
        let old = self.floor;
        self.floor = new;
        if let Err(e) = self.write_superblock() {
            self.floor = old;
            return Err(e);
        }
        Ok(new)
    }

    /// How the log ended when the volume was mounted.
    pub fn log_end(&self) -> LogEnd {
        self.log_end
    }

    pub fn area_bytes(&self) -> u64 {
        self.area_sectors * SECTOR as u64
    }

    /// Bytes of log in the active area.
    pub fn used(&self) -> u64 {
        self.tail
    }

    /// The active log area (0 or 1) and the log's generation.
    pub fn position(&self) -> (u32, u64) {
        (self.area, self.generation)
    }

    /// The volume's size (its superblock's; the disk may be larger).
    pub fn sectors(&self) -> u64 {
        self.sectors
    }

    pub fn into_device(self) -> B {
        self.dev
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A disk in memory that can stop taking writes (a crash).
    struct MemDisk {
        data: Vec<u8>,
        writes_left: Option<usize>,
    }

    impl Blocks for MemDisk {
        fn sectors(&self) -> u64 {
            (self.data.len() / SECTOR) as u64
        }
        fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), IoError> {
            let at = sector as usize * SECTOR;
            buf.copy_from_slice(self.data.get(at..at + buf.len()).ok_or(IoError)?);
            Ok(())
        }
        fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), IoError> {
            if let Some(n) = &mut self.writes_left {
                if *n == 0 {
                    return Err(IoError);
                }
                *n -= 1;
            }
            let at = sector as usize * SECTOR;
            self.data.get_mut(at..at + data.len()).ok_or(IoError)?.copy_from_slice(data);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), IoError> {
            Ok(())
        }
    }

    fn disk(sectors: usize) -> MemDisk {
        MemDisk { data: vec![0; sectors * SECTOR], writes_left: None }
    }

    /// A volume formatted on a blank disk of `sectors`.
    fn fresh(sectors: usize) -> (Volume<MemDisk>, Mounted) {
        (Volume::format(disk(sectors)).unwrap(), Mounted::Formatted)
    }

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn write_op(i: u8, len: usize) -> Op {
        Op::Write { path: w("\\f"), offset: u64::from(i) * 1000, data: vec![i; len], written: 1 }
    }

    fn remount(v: Volume<MemDisk>) -> (Volume<MemDisk>, Mounted) {
        let mut d = v.into_device();
        d.writes_left = None;
        Volume::mount(d).unwrap()
    }

    #[test]
    fn appends_stream_through_the_reserved_buffer_without_growing_it() {
        // Records past the stream size, in several appends: all read back,
        // and the reserved buffer never had to grow (no memory needed).
        let (mut v, _) = fresh(4000);
        v.reserve().unwrap();
        let cap = v.scratch.capacity();
        let mut all = Vec::new();
        for round in 0..3u8 {
            let ops: Vec<Op> = (0..7u8).map(|i| write_op(round * 10 + i, 20_000)).collect();
            v.append(&ops).unwrap();
            assert_eq!(v.scratch.capacity(), cap);
            all.extend(ops);
        }
        // A one-byte record leaves a partial sector, rewritten by the next.
        v.append(&[write_op(99, 1)]).unwrap();
        all.push(write_op(99, 1));
        v.append(&[write_op(98, 3)]).unwrap();
        all.push(write_op(98, 3));
        let (_, m) = remount(v);
        assert_eq!(m, Mounted::Log(all));
    }

    /// The area offset of the byte at `at` of the volume's active area
    /// (the disk's bytes), for tests that damage a record.
    fn area_byte(v: &Volume<MemDisk>, at: u64) -> usize {
        (v.area_start(v.area) * SECTOR as u64 + at) as usize
    }

    #[test]
    fn a_log_ending_just_before_a_read_boundary_mounts() {
        // A record whose end is 8 bytes before the first 64 KiB read
        // boundary: less than a header is left, so the reader drops what
        // it used and reads on, finding the end of the log there. The
        // tail is then in the middle of a sector the reader no longer
        // holds from its start.
        let (mut v, _) = fresh(4000);
        // 52 bytes of header and fields, then the data: 65528 in all.
        let first = write_op(1, CHUNK - 8 - 52);
        v.append(core::slice::from_ref(&first)).unwrap();
        assert_eq!(v.used(), CHUNK as u64 - 8);
        let (mut v, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![first.clone()]));
        assert_eq!(v.used(), CHUNK as u64 - 8);
        // Appending after it continues the log (the partial sector kept).
        v.append(&[write_op(2, 100)]).unwrap();
        let (_, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![first, write_op(2, 100)]));
    }

    #[test]
    fn a_record_torn_across_a_read_boundary_ends_the_log_there() {
        // The second record starts before 64 KiB and ends after it; its
        // bytes past the boundary never reached the disk (a power cut).
        let (mut v, _) = fresh(4000);
        let first = write_op(1, 60_000);
        v.append(core::slice::from_ref(&first)).unwrap();
        let tail = v.used();
        v.append(&[write_op(2, 20_000)]).unwrap();
        let at = area_byte(&v, CHUNK as u64);
        let mut d = v.into_device();
        d.data[at..at + 10_000].fill(0);
        let (mut v, m) = Volume::mount(d).unwrap();
        assert_eq!(m, Mounted::Log(vec![first.clone()]));
        assert_eq!(v.used(), tail);
        assert_eq!(v.log_end(), LogEnd::Damaged { at: tail });
        // The next append takes the torn record's place.
        v.append(&[write_op(3, 10)]).unwrap();
        let (v, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![first, write_op(3, 10)]));
        assert_eq!(v.log_end(), LogEnd::Clean);
    }

    #[test]
    fn a_damaged_header_whose_length_runs_past_the_area_ends_the_log() {
        let (mut v, _) = fresh(4000);
        let first = write_op(1, 100);
        v.append(core::slice::from_ref(&first)).unwrap();
        let tail = v.used();
        v.append(&[write_op(2, 100)]).unwrap();
        // The second record's length now reaches past the area's end.
        let at = area_byte(&v, tail) + 4;
        let mut d = v.into_device();
        d.data[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let (v, m) = Volume::mount(d).unwrap();
        assert_eq!(m, Mounted::Log(vec![first]));
        assert_eq!(v.used(), tail);
        assert_eq!(v.log_end(), LogEnd::Damaged { at: tail });
    }

    #[test]
    fn records_larger_than_a_read_are_read_back_and_so_is_what_follows() {
        // A path of 70,000 units (as deep trees reached by relative opens
        // make): its Create and Rename records are over 128 KiB, a Write
        // with 64 KiB of data too. All of them and the records after them
        // come back.
        let deep: Vec<u16> = core::iter::once(u16::from(b'\\'))
            .chain((0..70_000).map(|i| u16::from(b'a' + (i % 26) as u8)))
            .collect();
        let mut other = deep.clone();
        other.push(u16::from(b'2'));
        let ops = vec![
            Op::Create {
                path: deep.clone(),
                directory: false,
                attributes: 0x20,
                created: 1,
                written: 2,
                mode: None,
                case_sensitive: false,
            },
            Op::Write { path: deep.clone(), offset: 0, data: vec![7; 64 * 1024], written: 3 },
            Op::Rename { from: deep, to: other },
            write_op(5, 10),
        ];
        let (mut v, _) = fresh(20_000); // areas of 1 MiB
        v.reserve().unwrap();
        v.append(&ops).unwrap();
        v.append(&[write_op(6, 10)]).unwrap();
        let (_, m) = remount(v);
        let mut all = ops;
        all.push(write_op(6, 10));
        assert_eq!(m, Mounted::Log(all));
    }

    #[test]
    fn a_fresh_disk_is_formatted_and_records_survive_remounts() {
        let (mut v, m) = fresh(200);
        assert_eq!(m, Mounted::Formatted);
        v.append(&[write_op(1, 10)]).unwrap();
        v.append(&[write_op(2, 700), write_op(3, 5)]).unwrap();
        let (mut v, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![write_op(1, 10), write_op(2, 700), write_op(3, 5)]));
        // Appending after a remount continues the log.
        v.append(&[write_op(4, 3)]).unwrap();
        let (_, m) = remount(v);
        let Mounted::Log(ops) = m else { panic!() };
        assert_eq!(ops.len(), 4);
        assert_eq!(ops[3], write_op(4, 3));
    }

    #[test]
    fn a_disk_without_a_volume_is_not_formatted_by_mounting() {
        // Blank, or someone else's bytes: NotAVolume, nothing written.
        for fill in [0u8, 0x5a] {
            let mut d = disk(200);
            d.data.fill(fill);
            d.writes_left = Some(0);
            assert_eq!(Volume::mount(d).err(), Some(VolumeError::NotAVolume));
        }
    }

    /// A volume with a log of two records, and its disk's bytes.
    fn made(sectors: usize) -> (MemDisk, Vec<Op>) {
        let (mut v, _) = fresh(sectors);
        let ops = vec![write_op(1, 10), write_op(2, 700)];
        v.append(&ops).unwrap();
        (v.into_device(), ops)
    }

    /// Mounting `d` is refused with `why`, and nothing is written: the
    /// disk takes no write (one would fail the mount with Io instead).
    fn refused(mut d: MemDisk, why: Refusal) {
        d.writes_left = Some(0);
        assert_eq!(Volume::mount(d).err(), Some(VolumeError::Refused(why)));
    }

    #[test]
    fn a_torn_superblock_is_recovered_from_its_copy() {
        let (mut d, ops) = made(200);
        let good = d.data[..SECTOR].to_vec();
        // Torn (the CRC fails), then lost altogether (zeros).
        for damage in [|s: &mut [u8]| s[20] ^= 0xff, |s: &mut [u8]| s.fill(0)] {
            damage(&mut d.data[..SECTOR]);
            let (v, m) = Volume::mount(d).unwrap();
            assert_eq!(m, Mounted::Log(ops.clone()));
            assert!(v.found().recovered.is_some());
            d = v.into_device();
            assert_eq!(d.data[..SECTOR], good[..]);
        }
        // Both copies damaged: refused, untouched.
        d.data[20] ^= 0xff;
        let at = 1 + 2 * Volume::<MemDisk>::area_sectors_of(3, 200) as usize;
        d.data[at * SECTOR + 20] ^= 0xff;
        refused(d, Refusal::Damaged);
    }

    #[test]
    fn a_newer_volume_is_refused_untouched_and_its_floor_still_read() {
        let (d, _) = made(200);
        let mut v = Volume::mount(d).unwrap().0;
        v.raise_floor(Floor { floor: 7, highest: 9 }).unwrap();
        let mut d = v.into_device();
        // Layout version 4, as a later kernel might write it.
        d.data[8..12].copy_from_slice(&4u32.to_le_bytes());
        let crc = log::crc32(0, &d.data[..32]);
        d.data[32..36].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(Volume::floor_on(&mut d), Floor { floor: 7, highest: 9 });
        refused(d, Refusal::Newer(4));
    }

    #[test]
    fn a_grown_disk_keeps_its_volume_and_a_shrunk_one_is_refused() {
        let (d, ops) = made(200);
        let mut data = d.data.clone();
        data.resize(400 * SECTOR, 0);
        let (mut v, m) = Volume::mount(MemDisk { data, writes_left: None }).unwrap();
        assert_eq!(m, Mounted::Log(ops.clone()));
        assert_eq!(v.found().grown, Some(400));
        assert_eq!(v.sectors(), 200);
        assert_eq!(v.data_area(), Volume::format(disk(200)).unwrap().data_area());
        assert_eq!(v.crash_area(), Some((200 - CRASH_SECTORS, CRASH_SECTORS)));
        // Its superblock goes on recording the size it was made on.
        v.compact(&[write_op(3, 10)]).unwrap();
        let (v, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![write_op(3, 10)]));
        assert_eq!(v.sectors(), 200);
        let mut d = v.into_device();
        d.data.truncate(150 * SECTOR);
        refused(d, Refusal::Shrunk { recorded: 200, now: 150 });
    }

    #[test]
    fn a_volume_from_before_the_copy_gets_one() {
        let (mut d, ops) = made(200);
        let at = 1 + 2 * Volume::<MemDisk>::area_sectors_of(3, 200) as usize;
        d.data[at * SECTOR..(at + 1) * SECTOR].fill(0);
        let (v, m) = Volume::mount(d).unwrap();
        assert_eq!(m, Mounted::Log(ops));
        assert!(v.found().copy_rewritten);
        let d = v.into_device();
        assert_eq!(d.data[at * SECTOR..(at + 1) * SECTOR], d.data[..SECTOR]);
    }

    #[test]
    fn a_volume_formatted_over_an_older_one_reads_none_of_its_records() {
        // Records of 512 bytes: the new log's tail is on a sector boundary
        // where the old log (also generation 1) has its second record.
        let (mut v, _) = fresh(200);
        v.append(&[write_op(1, 460), write_op(2, 460)]).unwrap();
        let mut v = Volume::format(v.into_device()).unwrap();
        v.append(&[write_op(3, 460)]).unwrap();
        let (_, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![write_op(3, 460)]));
        // An empty new log too.
        let (mut v, _) = fresh(200);
        v.append(&[write_op(1, 460)]).unwrap();
        let v = Volume::format(v.into_device()).unwrap();
        let (_, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![]));
    }

    #[test]
    fn a_full_area_is_compacted_into_the_other() {
        let (mut v, _) = fresh(97); // areas of 20 sectors
        let mut appended = 0;
        let full = loop {
            match v.append(&[write_op(appended, 1000)]) {
                Ok(()) => appended += 1,
                Err(e) => break e,
            }
        };
        assert_eq!(full, VolumeError::Full);
        assert!(appended >= 5);
        v.compact(&[write_op(9, 100)]).unwrap();
        v.append(&[write_op(10, 100)]).unwrap();
        let (mut v, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![write_op(9, 100), write_op(10, 100)]));
        // And back to the first area, whose old records are another
        // generation's.
        v.compact(&[write_op(11, 10)]).unwrap();
        let (_, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![write_op(11, 10)]));
    }

    #[test]
    fn a_crash_loses_at_most_the_write_in_progress() {
        let (mut v, _) = fresh(200);
        v.append(&[write_op(1, 600)]).unwrap();
        // The next append's write never reaches the disk.
        let mut d = v.into_device();
        d.writes_left = Some(0);
        let (mut v, _) = Volume::mount(d).unwrap();
        assert!(v.append(&[write_op(2, 600)]).is_err());
        let (_, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![write_op(1, 600)]));

        // A compaction cut short leaves the old log in force.
        let (mut v, _) = fresh(200);
        v.append(&[write_op(1, 10)]).unwrap();
        let mut d = v.into_device();
        d.writes_left = Some(1); // the snapshot, not the superblock
        let (mut v, _) = Volume::mount(d).unwrap();
        assert!(v.compact(&[write_op(5, 10)]).is_err());
        let (_, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![write_op(1, 10)]));
    }

    #[test]
    fn a_too_large_snapshot_is_refused() {
        let (mut v, _) = fresh(97);
        assert_eq!(v.compact(&[write_op(1, 30_000)]), Err(VolumeError::Full));
        let (_, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![]));
    }

    #[test]
    fn new_volumes_keep_a_crash_area_and_version_1_volumes_still_mount() {
        // A new volume: the last CRASH_SECTORS sectors kept.
        let (mut v, _) = fresh(200);
        assert_eq!(v.crash_area(), Some((200 - CRASH_SECTORS, CRASH_SECTORS)));
        v.append(&[write_op(1, 10)]).unwrap();
        let (v, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![write_op(1, 10)]));
        // A version 1 volume (from before): mounted as it is, its log read,
        // no crash area.
        let mut d = v.into_device();
        d.data.fill(0);
        let mut old = Volume {
            dev: d,
            version: 1,
            area: 0,
            generation: 1,
            area_sectors: (200 - 1) / 2,
            tail: 0,
            last: [0; SECTOR],
            floor: Floor::default(),
            scratch: Vec::new(),
            log_end: LogEnd::Clean,
            sectors: 200,
            found: Found::default(),
            copy_failed: false,
        };
        let sb = old.superblock();
        old.dev.write(0, &sb).unwrap();
        old.append(&[write_op(2, 20)]).unwrap();
        let (v, m) = remount(old);
        assert_eq!(m, Mounted::Log(vec![write_op(2, 20)]));
        assert_eq!(v.crash_area(), None);
        assert_eq!(v.data_area(), None);
    }

    #[test]
    fn new_volumes_have_a_data_area_after_small_log_areas() {
        // A small disk: areas of a quarter each, the rest is data.
        let (v, _) = fresh(97);
        assert_eq!(v.area_bytes(), 20 * SECTOR as u64);
        // Data from sector 48 (41 rounded up to 8) to the crash area.
        assert_eq!(v.data_area(), Some((48, (97 - 16 - 48) / 8)));
        // 16 GiB: two 256 MiB areas (1/32 capped), the rest in clusters.
        let sectors = 16u64 << 21;
        let usable = sectors - 1 - CRASH_SECTORS;
        assert_eq!(Volume::<MemDisk>::area_sectors_of(3, sectors), MAX_AREA.min(usable / 32));
        // Version 2 volumes have none.
        assert_eq!(Volume::<MemDisk>::area_sectors_of(2, 200), (200 - 1 - CRASH_SECTORS) / 2);
    }

    #[test]
    fn the_rollback_floor_is_kept_and_only_raised() {
        let (mut v, _) = fresh(97);
        assert_eq!(v.floor(), Floor::default());
        let two = Floor { floor: 2, highest: 2 };
        assert_eq!(v.raise_floor(two).unwrap(), two);
        v.append(&[write_op(1, 10)]).unwrap();
        let (mut v, m) = remount(v);
        assert_eq!(m, Mounted::Log(vec![write_op(1, 10)]));
        assert_eq!(v.floor(), two);
        // Never lowered (a release 1 with floor 1 changes nothing); the
        // highest release seen goes up on its own.
        assert_eq!(v.raise_floor(Floor { floor: 1, highest: 1 }).unwrap(), two);
        assert_eq!(
            v.raise_floor(Floor { floor: 2, highest: 3 }).unwrap(),
            Floor { floor: 2, highest: 3 }
        );
        // A compaction rewrites the superblock: the floor stays.
        while v.append(&[write_op(2, 1000)]).is_ok() {}
        v.compact(&[write_op(9, 100)]).unwrap();
        let (v, _) = remount(v);
        assert_eq!(v.floor(), Floor { floor: 2, highest: 3 });
        // A later, longer version of the block still gives its floor.
        let mut d = v.into_device();
        let b = &mut d.data[FLOOR_AT..FLOOR_AT + 48];
        b[8..12].copy_from_slice(&2u32.to_le_bytes());
        b[12..16].copy_from_slice(&44u32.to_le_bytes());
        b[32..44].fill(7);
        let crc = log::crc32(0, &b[..44]);
        b[44..48].copy_from_slice(&crc.to_le_bytes());
        let (v, _) = Volume::mount(d).unwrap();
        assert_eq!(v.floor(), Floor { floor: 2, highest: 3 });
        // A damaged block reads as no floor, the volume still mounts; a
        // superblock from before the floor (zeros there) too.
        let mut d = v.into_device();
        d.data[FLOOR_AT + 16] ^= 1;
        let (v, m) = Volume::mount(d).unwrap();
        assert_eq!(m, Mounted::Log(vec![write_op(9, 100)]));
        assert_eq!(v.floor(), Floor::default());
        let mut d = v.into_device();
        d.data[FLOOR_AT..FLOOR_AT + FLOOR_LEN + 4].fill(0);
        let (v, _) = Volume::mount(d).unwrap();
        assert_eq!(v.floor(), Floor::default());
    }
}
