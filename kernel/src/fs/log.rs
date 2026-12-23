//! The change log that keeps C: across reboots (D2): what changed in the
//! ramfs after boot, as records keyed by path (node ids do not survive a
//! reboot). `fs::volume` stores the records on the disk; replaying them
//! over the boot's files (`RamFs::apply`) brings the changes back.
//!
//! A record: magic `GLOG`, payload length (u32), the log's generation
//! (u64), the kind (u8), the record format's version (u8: VERSION; 0 in
//! records written before it existed reads as 1, the same layout), 2
//! reserved bytes, a CRC-32 of the header (CRC
//! field zero) and payload, then the payload, padded to 8 bytes. A record
//! whose magic, generation or CRC does not match ends the log (a torn
//! write, or older contents of the disk). Paths are u32 length + UTF-16
//! units; descriptors and symbolic links' targets u32 length + bytes
//! (0: none). Little endian.

use crate::mm::heap::TryVec;
use alloc::vec::Vec;

/// One change, by path from the volume root (`\a\b`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// A directory or file was created (a file: emptied if it exists).
    /// Version 3 added its POSIX permission bits (None: made without them)
    /// and a directory's case sensitivity; older records have neither.
    Create {
        path: Vec<u16>,
        directory: bool,
        attributes: u32,
        created: u64,
        written: u64,
        mode: Option<u16>,
        case_sensitive: bool,
    },
    Write {
        path: Vec<u16>,
        offset: u64,
        data: Vec<u8>,
        written: u64,
    },
    SetSize {
        path: Vec<u16>,
        size: u64,
        written: u64,
    },
    /// The times and attributes (version 2 added the access time; a
    /// version 1 record's is its write time).
    SetBasic {
        path: Vec<u16>,
        created: u64,
        accessed: u64,
        written: u64,
        attributes: u32,
    },
    SetSecurity {
        path: Vec<u16>,
        descriptor: Vec<u8>,
    },
    Rename {
        from: Vec<u16>,
        to: Vec<u16>,
    },
    /// The name removed (a directory with everything below it; a file's
    /// node lives on under its other hard links).
    Delete {
        path: Vec<u16>,
    },
    /// The POSIX permission bits changed (version 3).
    SetMode {
        path: Vec<u16>,
        mode: u16,
    },
    /// A symbolic link was created, pointing at `target` (version 3).
    Symlink {
        path: Vec<u16>,
        target: Vec<u8>,
        created: u64,
    },
    /// `to` was made another name (a hard link) of the node at `from`
    /// (version 3).
    Link {
        from: Vec<u16>,
        to: Vec<u16>,
    },
    /// A file on a volume with a data area (D4): its size, write time, and
    /// pages that now live in clusters of the data area (`runs`: `count`
    /// pages from `page` in clusters from `cluster`; other pages keep
    /// theirs). The clusters hold the pages' data before the record is
    /// written (version 4).
    Clusters {
        path: Vec<u16>,
        size: u64,
        written: u64,
        runs: Vec<Run>,
    },
    /// The node's reparse point (NT's FSCTL_SET_REPARSE_POINT): its tag
    /// and data; tag 0: it has none any more (version 5).
    SetReparse {
        path: Vec<u16>,
        tag: u32,
        data: Vec<u8>,
    },
    /// The node's 8.3 short name in its directory (NT's
    /// FileShortNameInformation); empty: it has none any more
    /// (version 6).
    SetShortName {
        path: Vec<u16>,
        short: Vec<u16>,
    },
}

/// Consecutive pages of a file in consecutive clusters (`Op::Clusters`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub page: u64,
    pub cluster: u32,
    pub count: u32,
}

/// The most runs one Clusters record carries (64 KiB of runs, as a Write
/// carries at most MAX_WRITE of data).
pub const MAX_RUNS: usize = 4096;

const MAGIC: u32 = u32::from_le_bytes(*b"GLOG");
/// The record format's version (ARCHITECTURE invariant 3). A reader takes
/// this one and the ones before it; a record of a newer version ends the
/// log for it (as an unknown record would), so an older kernel never
/// misreads a newer one's records.
/// 2: SetBasic carries the access time after the attributes.
/// 3: Create carries the POSIX mode and case sensitivity after the times;
/// the SetMode, Symlink and Link records (LX seam 4).
/// 4: the Clusters record (a disk-backed C:, D4).
/// 5: the SetReparse record (NT symbolic links and other reparse points).
/// 6: the SetShortName record (8.3 short names a program sets).
pub const VERSION: u8 = 6;
/// Create's mode field when the node has no POSIX mode.
const NO_MODE: u32 = u32::MAX;
/// Create's flag bit: a case-sensitive directory.
const CASE_SENSITIVE: u32 = 1;
pub const HEADER: usize = 24;
/// How much data one Write record carries at most.
pub const MAX_WRITE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoMemory;

/// CRC-32 (IEEE 802.3, reflected, as zlib computes it).
pub fn crc32(crc: u32, data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };
    let mut c = !crc;
    for &b in data {
        c = TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), NoMemory> {
    out.try_extend_from_slice(bytes).map_err(|_| NoMemory)
}

fn put_path(out: &mut Vec<u8>, path: &[u16]) -> Result<(), NoMemory> {
    put(out, &(path.len() as u32).to_le_bytes())?;
    for u in path {
        put(out, &u.to_le_bytes())?;
    }
    Ok(())
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), NoMemory> {
    put(out, &(bytes.len() as u32).to_le_bytes())?;
    put(out, bytes)
}

impl Op {
    fn kind(&self) -> u8 {
        match self {
            Op::Create { .. } => 1,
            Op::Write { .. } => 2,
            Op::SetSize { .. } => 3,
            Op::SetBasic { .. } => 4,
            Op::SetSecurity { .. } => 5,
            Op::Rename { .. } => 6,
            Op::Delete { .. } => 7,
            Op::SetMode { .. } => 8,
            Op::Symlink { .. } => 9,
            Op::Link { .. } => 10,
            Op::Clusters { .. } => 11,
            Op::SetReparse { .. } => 12,
            Op::SetShortName { .. } => 13,
        }
    }

    fn payload(&self, out: &mut Vec<u8>) -> Result<(), NoMemory> {
        match self {
            Op::Create { path, directory, attributes, created, written, mode, case_sensitive } => {
                put_path(out, path)?;
                put(out, &[u8::from(*directory)])?;
                put(out, &attributes.to_le_bytes())?;
                put(out, &created.to_le_bytes())?;
                put(out, &written.to_le_bytes())?;
                put(out, &mode.map_or(NO_MODE, u32::from).to_le_bytes())?;
                let flags = if *case_sensitive { CASE_SENSITIVE } else { 0 };
                put(out, &flags.to_le_bytes())
            }
            Op::Write { path, offset, data, written } => {
                put_path(out, path)?;
                put(out, &offset.to_le_bytes())?;
                put(out, &written.to_le_bytes())?;
                put_bytes(out, data)
            }
            Op::SetSize { path, size, written } => {
                put_path(out, path)?;
                put(out, &size.to_le_bytes())?;
                put(out, &written.to_le_bytes())
            }
            Op::SetBasic { path, created, accessed, written, attributes } => {
                put_path(out, path)?;
                put(out, &created.to_le_bytes())?;
                put(out, &written.to_le_bytes())?;
                put(out, &attributes.to_le_bytes())?;
                put(out, &accessed.to_le_bytes())
            }
            Op::SetSecurity { path, descriptor } => {
                put_path(out, path)?;
                put_bytes(out, descriptor)
            }
            Op::Rename { from, to } => {
                put_path(out, from)?;
                put_path(out, to)
            }
            Op::Delete { path } => put_path(out, path),
            Op::SetMode { path, mode } => {
                put_path(out, path)?;
                put(out, &u32::from(*mode).to_le_bytes())
            }
            Op::Symlink { path, target, created } => {
                put_path(out, path)?;
                put(out, &created.to_le_bytes())?;
                put_bytes(out, target)
            }
            Op::Link { from, to } => {
                put_path(out, from)?;
                put_path(out, to)
            }
            Op::Clusters { path, size, written, runs } => {
                put_path(out, path)?;
                put(out, &size.to_le_bytes())?;
                put(out, &written.to_le_bytes())?;
                put(out, &(runs.len() as u32).to_le_bytes())?;
                for r in runs {
                    put(out, &r.page.to_le_bytes())?;
                    put(out, &r.cluster.to_le_bytes())?;
                    put(out, &r.count.to_le_bytes())?;
                }
                Ok(())
            }
            Op::SetReparse { path, tag, data } => {
                put_path(out, path)?;
                put(out, &tag.to_le_bytes())?;
                put_bytes(out, data)
            }
            Op::SetShortName { path, short } => {
                put_path(out, path)?;
                put_path(out, short)
            }
        }
    }

    /// Appends this change's record (of log generation `generation`) to
    /// `out`.
    pub fn encode(&self, generation: u64, out: &mut Vec<u8>) -> Result<(), NoMemory> {
        let start = out.len();
        put(out, &[0; HEADER])?;
        self.payload(out)?;
        let len = out.len() - start - HEADER;
        let header = &mut out[start..start + HEADER];
        header[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        header[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        header[8..16].copy_from_slice(&generation.to_le_bytes());
        header[16] = self.kind();
        header[17] = VERSION;
        let crc = crc32(0, &out[start..]);
        out[start + 20..start + 24].copy_from_slice(&crc.to_le_bytes());
        while !(out.len() - start).is_multiple_of(8) {
            put(out, &[0])?;
        }
        Ok(())
    }
}

/// What the start of `bytes` holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Decoded {
    /// A record and its length on disk (padded).
    Record(Op, usize),
    /// A record whose end is not in `bytes` yet: read at least this many.
    Need(usize),
    /// Not a record of this generation: the log ends here.
    End,
    NoMemory,
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn path(&mut self) -> Option<Result<Vec<u16>, NoMemory>> {
        let n = self.u32()? as usize;
        let raw = self.take(n.checked_mul(2)?)?;
        let mut v = Vec::new();
        if v.try_reserve_exact(n).is_err() {
            return Some(Err(NoMemory));
        }
        v.extend(raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])));
        Some(Ok(v))
    }

    fn bytes(&mut self) -> Option<Result<Vec<u8>, NoMemory>> {
        let n = self.u32()? as usize;
        let raw = self.take(n)?;
        let mut v = Vec::new();
        Some(v.try_extend_from_slice(raw).map(|()| v).map_err(|_| NoMemory))
    }
}

/// Whether `bytes` start with a record header of log generation
/// `generation` (whether or not the record checks out): a log that ends
/// at one ended at a torn or damaged record, not at its end.
pub fn of_generation(bytes: &[u8], generation: u64) -> bool {
    bytes.len() >= 16
        && bytes[0..4] == MAGIC.to_le_bytes()
        && bytes[8..16] == generation.to_le_bytes()
}

/// Decodes the record at the start of `bytes` if it belongs to log
/// generation `generation`.
pub fn decode(bytes: &[u8], generation: u64) -> Decoded {
    if bytes.len() < HEADER {
        return Decoded::Need(HEADER);
    }
    let field =
        |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    let len = field(4) as usize;
    if !of_generation(bytes, generation) || bytes[17] > VERSION {
        return Decoded::End;
    }
    // Any length: a record is as long as what it carries (a path has no
    // bound), and the reader's bound is the area it is in.
    let Some(total) = HEADER.checked_add(len).and_then(|n| n.checked_next_multiple_of(8)) else {
        return Decoded::End;
    };
    if bytes.len() < HEADER + len {
        return Decoded::Need(total);
    }
    let mut header = [0u8; HEADER];
    header.copy_from_slice(&bytes[..HEADER]);
    header[20..24].fill(0);
    let crc = crc32(crc32(0, &header), &bytes[HEADER..HEADER + len]);
    if crc != field(20) {
        return Decoded::End;
    }
    let mut r = Reader { b: &bytes[HEADER..HEADER + len], at: 0 };
    let op = match parse(bytes[16], bytes[17].max(1), &mut r) {
        Some(Ok(op)) => op,
        Some(Err(NoMemory)) => return Decoded::NoMemory,
        None => return Decoded::End,
    };
    Decoded::Record(op, total)
}

fn parse(kind: u8, version: u8, r: &mut Reader<'_>) -> Option<Result<Op, NoMemory>> {
    macro_rules! path {
        () => {
            match r.path()? {
                Ok(p) => p,
                Err(e) => return Some(Err(e)),
            }
        };
    }
    Some(Ok(match kind {
        1 => {
            let path = path!();
            let directory = r.take(1)?[0] != 0;
            let (attributes, created, written) = (r.u32()?, r.u64()?, r.u64()?);
            let (mode, case_sensitive) = if version >= 3 {
                let (mode, flags) = (r.u32()?, r.u32()?);
                (u16::try_from(mode).ok(), flags & CASE_SENSITIVE != 0)
            } else {
                (None, false)
            };
            Op::Create { path, directory, attributes, created, written, mode, case_sensitive }
        }
        2 => {
            let path = path!();
            let (offset, written) = (r.u64()?, r.u64()?);
            match r.bytes()? {
                Ok(data) => Op::Write { path, offset, data, written },
                Err(e) => return Some(Err(e)),
            }
        }
        3 => {
            let path = path!();
            Op::SetSize { path, size: r.u64()?, written: r.u64()? }
        }
        4 => {
            let path = path!();
            let (created, written, attributes) = (r.u64()?, r.u64()?, r.u32()?);
            let accessed = if version >= 2 { r.u64()? } else { written };
            Op::SetBasic { path, created, accessed, written, attributes }
        }
        5 => {
            let path = path!();
            match r.bytes()? {
                Ok(descriptor) => Op::SetSecurity { path, descriptor },
                Err(e) => return Some(Err(e)),
            }
        }
        6 => {
            let from = path!();
            let to = path!();
            Op::Rename { from, to }
        }
        7 => Op::Delete { path: path!() },
        8 if version >= 3 => {
            let path = path!();
            Op::SetMode { path, mode: u16::try_from(r.u32()?).ok()? }
        }
        9 if version >= 3 => {
            let path = path!();
            let created = r.u64()?;
            match r.bytes()? {
                Ok(target) => Op::Symlink { path, target, created },
                Err(e) => return Some(Err(e)),
            }
        }
        10 if version >= 3 => {
            let from = path!();
            let to = path!();
            Op::Link { from, to }
        }
        11 if version >= 4 => {
            let path = path!();
            let (size, written, n) = (r.u64()?, r.u64()?, r.u32()? as usize);
            if n > MAX_RUNS {
                return None;
            }
            let mut runs = Vec::new();
            if runs.try_reserve_exact(n).is_err() {
                return Some(Err(NoMemory));
            }
            for _ in 0..n {
                let run = Run { page: r.u64()?, cluster: r.u32()?, count: r.u32()? };
                if runs.try_push(run).is_err() {
                    return Some(Err(NoMemory));
                }
            }
            Op::Clusters { path, size, written, runs }
        }
        13 if version >= 6 => {
            let path = path!();
            let short = path!();
            Op::SetShortName { path, short }
        }
        12 if version >= 5 => {
            let path = path!();
            let tag = r.u32()?;
            match r.bytes()? {
                Ok(data) => Op::SetReparse { path, tag, data },
                Err(e) => return Some(Err(e)),
            }
        }
        _ => return None,
    }))
}

#[cfg(test)]
mod tests {

    #[test]
    fn records_of_any_size_decode() {
        // A Rename between two paths of 40,000 units: a payload over
        // 128 KiB, which the reader once took for the log's end although
        // the writer wrote it.
        let long: Vec<u16> = (0..40_000).map(|i| u16::from(b'a' + (i % 26) as u8)).collect();
        let op = Op::Rename { from: long.clone(), to: long };
        let mut out = Vec::new();
        op.encode(3, &mut out).unwrap();
        assert!(out.len() > 128 * 1024);
        assert_eq!(decode(&out[..100], 3), Decoded::Need(out.len()));
        assert_eq!(decode(&out, 3), Decoded::Record(op, out.len()));
        // A header that names a length no buffer can hold is not a record.
        let mut huge = out[..HEADER].to_vec();
        huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(decode(&huge, 3), Decoded::Need(_) | Decoded::End));
        assert!(of_generation(&huge, 3) && !of_generation(&huge, 4));
    }

    #[test]
    fn records_carry_their_format_version() {
        let op = Op::Delete { path: alloc::vec![u16::from(b'a')] };
        let mut out = Vec::new();
        op.encode(5, &mut out).unwrap();
        assert_eq!(out[17], VERSION);
        assert!(matches!(decode(&out, 5), Decoded::Record(..)));
        // A record from before the version (0) reads the same.
        let mut old = out.clone();
        old[17] = 0;
        old[20..24].fill(0);
        let crc =
            crc32(0, &old[..HEADER + u32::from_le_bytes(old[4..8].try_into().unwrap()) as usize]);
        old[20..24].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(decode(&old, 5), Decoded::Record(..)));
        // A newer version ends the log here.
        let mut newer = out.clone();
        newer[17] = VERSION + 1;
        assert_eq!(decode(&newer, 5), Decoded::End);
    }

    #[test]
    fn a_version_1_set_basic_was_accessed_when_written() {
        let path = alloc::vec![u16::from(b'f')];
        let op = Op::SetBasic {
            path: path.clone(),
            created: 1,
            accessed: 3,
            written: 2,
            attributes: 0x20,
        };
        let mut out = Vec::new();
        op.encode(5, &mut out).unwrap();
        // Version 1's layout: the same payload without the access time.
        let len = u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize - 8;
        let mut old = out[..HEADER + len].to_vec();
        old[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        old[17] = 1;
        old[20..24].fill(0);
        let crc = crc32(0, &old);
        old[20..24].copy_from_slice(&crc.to_le_bytes());
        let want = Op::SetBasic { path, created: 1, accessed: 2, written: 2, attributes: 0x20 };
        assert!(matches!(decode(&old, 5), Decoded::Record(op, _) if op == want));
    }

    use super::*;

    /// `op`'s record as an older format `version` wrote it: the payload's
    /// last `drop` bytes left out.
    fn as_version(op: &Op, version: u8, drop: usize) -> Vec<u8> {
        let mut out = Vec::new();
        op.encode(5, &mut out).unwrap();
        let len = u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize - drop;
        let mut old = out[..HEADER + len].to_vec();
        old[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        old[17] = version;
        old[20..24].fill(0);
        let crc = crc32(0, &old);
        old[20..24].copy_from_slice(&crc.to_le_bytes());
        old
    }

    /// A Create of version 2 (before POSIX modes) still reads: no mode,
    /// not case-sensitive. The kinds version 3 added are not records of an
    /// older version (they end the log there).
    #[test]
    fn a_version_2_create_has_no_mode() {
        let path = w("\\d");
        let op = Op::Create {
            path: path.clone(),
            directory: true,
            attributes: 0x10,
            created: 1,
            written: 2,
            mode: Some(0o700),
            case_sensitive: true,
        };
        let old = as_version(&op, 2, 8);
        let want = Op::Create {
            path,
            directory: true,
            attributes: 0x10,
            created: 1,
            written: 2,
            mode: None,
            case_sensitive: false,
        };
        assert!(matches!(decode(&old, 5), Decoded::Record(op, _) if op == want));
        let link = Op::Link { from: w("\\a"), to: w("\\b") };
        assert_eq!(decode(&as_version(&link, 2, 0), 5), Decoded::End);
        // Nor is version 4's Clusters a record of version 3.
        let clusters = Op::Clusters { path: w("\\a"), size: 1, written: 2, runs: vec![] };
        assert_eq!(decode(&as_version(&clusters, 3, 0), 5), Decoded::End);
    }

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn all_kinds() -> Vec<Op> {
        vec![
            Op::Create {
                path: w("\\d"),
                directory: true,
                attributes: 0x10,
                created: 5,
                written: 6,
                mode: Some(0o750),
                case_sensitive: true,
            },
            Op::Create {
                path: w("\\n"),
                directory: false,
                attributes: 0x20,
                created: 5,
                written: 6,
                mode: None,
                case_sensitive: false,
            },
            Op::Write { path: w("\\d\\f"), offset: 7, data: vec![1, 2, 3], written: 9 },
            Op::SetSize { path: w("\\d\\f"), size: 2, written: 10 },
            Op::SetBasic {
                path: w("\\d\\f"),
                created: 1,
                accessed: 3,
                written: 2,
                attributes: 0x22,
            },
            Op::SetSecurity { path: w("\\d"), descriptor: vec![1, 0, 4, 0x80] },
            Op::Rename { from: w("\\d\\f"), to: w("\\d\\g") },
            Op::Delete { path: w("\\d\\g") },
            Op::SetMode { path: w("\\d\\h"), mode: 0o4755 },
            Op::Symlink { path: w("\\d\\s"), target: b"../t".to_vec(), created: 11 },
            Op::Link { from: w("\\d\\h"), to: w("\\d\\h2") },
            Op::Clusters {
                path: w("\\d\\h"),
                size: 9000,
                written: 12,
                runs: vec![
                    Run { page: 0, cluster: 7, count: 2 },
                    Run { page: 5, cluster: 1, count: 1 },
                ],
            },
            Op::SetReparse { path: w("\\d\\l"), tag: 0xa000_000c, data: vec![1, 2, 3] },
            Op::SetShortName { path: w("\\d\\long-name.ini"), short: w("GALASH~1.INI") },
            Op::SetShortName { path: w("\\d\\long-name.ini"), short: Vec::new() },
        ]
    }

    #[test]
    fn crc32_matches_zlib() {
        assert_eq!(crc32(0, b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(crc32(0, b"1234"), b"56789"), 0xcbf4_3926);
    }

    #[test]
    fn records_round_trip() {
        let mut bytes = Vec::new();
        for op in all_kinds() {
            op.encode(3, &mut bytes).unwrap();
        }
        assert!(bytes.len().is_multiple_of(8));
        let mut at = 0;
        let mut back = Vec::new();
        while let Decoded::Record(op, n) = decode(&bytes[at..], 3) {
            back.push(op);
            at += n;
        }
        assert_eq!(back, all_kinds());
        assert_eq!(at, bytes.len());
        assert_eq!(decode(&bytes[at..], 3), Decoded::Need(HEADER));
    }

    #[test]
    fn the_log_ends_at_a_bad_record() {
        let mut bytes = Vec::new();
        all_kinds()[1].encode(3, &mut bytes).unwrap();
        // Another generation: older contents of the disk.
        assert_eq!(decode(&bytes, 4), Decoded::End);
        // A torn write.
        let mut torn = bytes.clone();
        torn[HEADER + 2] ^= 1;
        assert_eq!(decode(&torn, 3), Decoded::End);
        // Zeros.
        assert_eq!(decode(&[0; 64], 3), Decoded::End);
        // Not all there yet.
        assert!(matches!(decode(&bytes[..HEADER + 1], 3), Decoded::Need(n) if n == bytes.len()));
    }
}
