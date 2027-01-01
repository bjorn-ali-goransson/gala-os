//! Reading cabinet files (`.cab`), written from Microsoft's published
//! specifications [MS-CAB] (the header, folders, files, data blocks and
//! their checksum) and [MS-MCI] (MSZIP: each data block is `CK` and a
//! deflate stream (RFC 1951) whose window carries over from the folder's
//! previous blocks; inflated by `miniz_oxide`, which is given the
//! folder's output so far as the history).
//!
//! Supported: compression types none, MSZIP and LZX ([`crate::lzx`]),
//! reserved areas, data checksums (checked when not 0). Not supported
//! (an error says which): Quantum, cabinets spanning several files (a
//! folder continued from or into another cabinet).
//!
//! Two ways in: [`Cabinet`] reads one that is in memory, whole folders at
//! a time; the pieces it is made of ([`Header`], [`Reserve`], [`Folder`],
//! [`Entry`], [`Block`], [`Unpacker`]) serve one that is read bit by bit
//! (gala's cabinet.dll, whose callers do the reading).
//!
//! Untrusted input: sizes are checked against the file and against each
//! other before anything is allocated (a folder's output is the sum of
//! its blocks' sizes, at most 32 KiB each); errors give the offset, the
//! folder, the block or the file's name.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

/// Why a cabinet could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a cabinet, or its structures are cut short or inconsistent.
    Corrupt(String),
    /// A valid feature this reader does not have.
    Unsupported(String),
    /// A data block's checksum or a file's bytes do not match.
    Damaged(String),
    /// A buffer of this many bytes could not be allocated.
    OutOfMemory(u64),
}

impl Error {
    /// The error with where it was found put before what it says.
    fn at(self, place: fmt::Arguments<'_>) -> Error {
        match self {
            Error::Corrupt(what) => Error::Corrupt(alloc::format!("{place}: {what}")),
            Error::Unsupported(what) => Error::Unsupported(alloc::format!("{place}: {what}")),
            Error::Damaged(what) => Error::Damaged(alloc::format!("{place}: {what}")),
            Error::OutOfMemory(n) => Error::OutOfMemory(n),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Corrupt(what) => write!(f, "not a valid cabinet: {what}"),
            Error::Unsupported(what) => write!(f, "cabinet feature not supported: {what}"),
            Error::Damaged(what) => write!(f, "cabinet data is damaged: {what}"),
            Error::OutOfMemory(n) => write!(f, "out of memory reading a cabinet ({n} bytes)"),
        }
    }
}

/// [`Cabinet::extract_all`]'s error: the cabinet's, or the callback's.
#[derive(Debug)]
pub enum ExtractError<E> {
    Cab(Error),
    Caller(E),
}

macro_rules! corrupt {
    ($($t:tt)*) => { Error::Corrupt(alloc::format!($($t)*)) };
}

/// The compression of a folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    None,
    MsZip,
    Quantum,
    /// LZX with a window of 2^n bytes.
    Lzx(u8),
    Other(u16),
}

/// The part every cabinet's header has (CFHEADER up to its optional
/// fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The cabinet's bytes.
    pub size: u32,
    /// The offset of the first file entry.
    pub files_at: u32,
    /// The format's version, `major << 8 | minor`.
    pub version: u16,
    pub folders: u16,
    pub files: u16,
    pub flags: u16,
    /// The cabinet's set id and index (for spanning sets).
    pub set_id: u16,
    pub index: u16,
}

impl Header {
    pub const SIZE: usize = 36;
    /// The flags: names of the previous and of the next cabinet of the set
    /// follow; areas are reserved ([`Reserve`]).
    pub const PREVIOUS: u16 = 1;
    pub const NEXT: u16 = 2;
    pub const RESERVES: u16 = 4;

    /// The header at the start of `b`.
    pub fn parse(b: &[u8]) -> Result<Header, Error> {
        if b.get(..4) != Some(b"MSCF") {
            return Err(corrupt!("no MSCF signature at offset 0"));
        }
        Ok(Header {
            size: u32_at(b, 8)?,
            files_at: u32_at(b, 16)?,
            version: u16_at(b, 24)?,
            folders: u16_at(b, 26)?,
            files: u16_at(b, 28)?,
            flags: u16_at(b, 30)?,
            set_id: u16_at(b, 32)?,
            index: u16_at(b, 34)?,
        })
    }

    /// Whether it is the version there is, the one Windows takes.
    pub fn known_version(&self) -> bool {
        self.version == 0x0103
    }
}

/// The bytes set aside for programs: in the header, in each folder's entry
/// and in each data block (behind the header when its flags say so).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reserve {
    pub header: u16,
    pub folder: u8,
    pub block: u8,
}

impl Reserve {
    pub const SIZE: usize = 4;

    pub fn parse(b: [u8; Self::SIZE]) -> Reserve {
        Reserve { header: u16::from_le_bytes([b[0], b[1]]), folder: b[2], block: b[3] }
    }
}

/// A folder: a run of data blocks compressed as one stream.
#[derive(Clone, Copy, Debug)]
pub struct Folder {
    /// The offset of its first data block.
    pub data_offset: u32,
    pub blocks: u16,
    pub compression: Compression,
}

impl Folder {
    /// The bytes of its entry, before the reserved ones.
    pub const SIZE: usize = 8;

    pub fn parse(b: [u8; Self::SIZE]) -> Folder {
        let ty = u16::from_le_bytes([b[6], b[7]]);
        let compression = match ty & 0x000f {
            0 => Compression::None,
            1 => Compression::MsZip,
            2 => Compression::Quantum,
            3 => Compression::Lzx(((ty >> 8) & 0x1f) as u8),
            _ => Compression::Other(ty),
        };
        Folder {
            data_offset: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            blocks: u16::from_le_bytes([b[4], b[5]]),
            compression,
        }
    }
}

/// A file's entry without its name (a NUL-terminated string behind it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub size: u32,
    /// The offset in its folder's uncompressed data.
    pub offset: u32,
    /// The folder's index, or from [`Entry::CONTINUED`] on: the file goes on
    /// from or into another cabinet of the set.
    pub folder: u16,
    /// MS-DOS date and time.
    pub date: u16,
    pub time: u16,
    pub attributes: u16,
}

impl Entry {
    pub const SIZE: usize = 16;
    pub const CONTINUED: u16 = 0xfffd;

    pub fn parse(b: [u8; Self::SIZE]) -> Entry {
        let word = |at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
        Entry {
            size: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            offset: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            folder: word(8),
            date: word(10),
            time: word(12),
            attributes: word(14),
        }
    }
}

/// A data block's head (CFDATA before the reserved bytes and the data).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    checksum: u32,
    /// The bytes of its data, and what they become.
    pub packed: u16,
    pub unpacked: u16,
}

impl Block {
    pub const SIZE: usize = 8;

    pub fn parse(b: [u8; Self::SIZE]) -> Block {
        Block {
            checksum: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            packed: u16::from_le_bytes([b[4], b[5]]),
            unpacked: u16::from_le_bytes([b[6], b[7]]),
        }
    }

    /// Whether the block's data is what its checksum was made of (0: there
    /// is none). `head` is the block's head with the reserved bytes.
    pub fn check(&self, head: &[u8], data: &[u8]) -> Result<(), Error> {
        if self.checksum == 0 {
            return Ok(());
        }
        let c = checksum(head.get(4..).unwrap_or_default(), checksum(data, 0));
        if c != self.checksum {
            return Err(Error::Damaged(alloc::format!(
                "checksum {c:#010x}, stored {:#010x}",
                self.checksum
            )));
        }
        Ok(())
    }
}

/// One folder's decompression, block after block.
pub struct Unpacker {
    compression: Compression,
    lzx: Option<crate::lzx::Decoder>,
}

impl Unpacker {
    /// How far back a block's data may reach into what the blocks before it
    /// became, whatever the compression.
    pub const HISTORY: usize = MAX_BLOCK;

    /// An unpacker for a folder compressed so.
    pub fn new(compression: Compression) -> Result<Unpacker, Error> {
        let lzx = match compression {
            Compression::None | Compression::MsZip => None,
            Compression::Lzx(w) if (15..=21).contains(&w) => {
                Some(crate::lzx::Decoder::new(w).map_err(|e| match e {
                    crate::lzx::Error::OutOfMemory(n) => Error::OutOfMemory(n),
                    e => corrupt!("{e}"),
                })?)
            }
            Compression::Lzx(w) => {
                return Err(corrupt!("LZX window 2^{w} (cabinets allow 2^15 to 2^21)"));
            }
            Compression::Quantum => {
                return Err(Error::Unsupported("Quantum compression".into()));
            }
            Compression::Other(t) => {
                return Err(Error::Unsupported(alloc::format!("compression type {t:#x}")));
            }
        };
        Ok(Unpacker { compression, lzx })
    }

    /// Whether a block of these sizes can be the folder's.
    pub fn accepts(&self, block: &Block) -> Result<(), Error> {
        let (packed, unpacked) = (usize::from(block.packed), usize::from(block.unpacked));
        if unpacked > MAX_BLOCK {
            return Err(corrupt!("{unpacked} uncompressed bytes (most 32768)"));
        }
        match self.compression {
            Compression::MsZip if packed < 2 && unpacked > 0 => {
                Err(corrupt!("{packed} bytes cannot hold an MSZIP block"))
            }
            Compression::None if packed != unpacked => {
                Err(corrupt!("stored, but {packed} bytes become {unpacked}"))
            }
            _ => Ok(()),
        }
    }

    /// Appends what the block's `data` becomes, `size` bytes, to `out`,
    /// which ends with (at least) the last [`Unpacker::HISTORY`] bytes the
    /// folder's blocks before this one became.
    pub fn block(&mut self, data: &[u8], size: usize, out: &mut Vec<u8>) -> Result<(), Error> {
        out.try_reserve(size).map_err(|_| Error::OutOfMemory(size as u64))?;
        if let Some(d) = &mut self.lzx {
            return d.frame(data, size, out).map_err(|e| match e {
                crate::lzx::Error::OutOfMemory(n) => Error::OutOfMemory(n),
                e => Error::Damaged(alloc::format!("{e}")),
            });
        }
        if self.compression == Compression::None {
            out.extend_from_slice(data);
            return Ok(());
        }
        if data.get(..2) != Some(b"CK") {
            return Err(corrupt!("no MSZIP signature CK"));
        }
        let pos = out.len();
        out.resize(pos + size, 0);
        let mut state = DecompressorOxide::new();
        let (status, _, written) = decompress(
            &mut state,
            &data[2..],
            &mut out[..pos + size],
            pos,
            inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        );
        if status != TINFLStatus::Done || written != size {
            return Err(Error::Damaged(alloc::format!(
                "MSZIP inflate {status:?} after {written} of {size} bytes"
            )));
        }
        Ok(())
    }
}

/// A file in the cabinet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CabFile {
    /// The name as stored (`\` separated; UTF-8 when the attribute says
    /// so, else taken as Latin-1).
    pub name: String,
    pub size: u32,
    /// The offset in its folder's uncompressed data.
    pub offset: u32,
    pub folder: u16,
    /// MS-DOS date and time.
    pub date: u16,
    pub time: u16,
    pub attributes: u16,
}

impl CabFile {
    /// `_A_NAME_IS_UTF`.
    pub const NAME_IS_UTF: u16 = 0x80;
}

/// A cabinet held in memory.
pub struct Cabinet<'a> {
    data: &'a [u8],
    /// Bytes of per-block reserved data.
    data_reserve: usize,
    pub folders: Vec<Folder>,
    pub files: Vec<CabFile>,
    /// The cabinet's set id and index (for spanning sets).
    pub set_id: u16,
    pub index: u16,
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, Error> {
    b.get(at..at.wrapping_add(2))
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| corrupt!("cut short at offset {at} ({} bytes)", b.len()))
}

/// The `N` bytes at `at`.
fn array_at<const N: usize>(b: &[u8], at: usize) -> Result<[u8; N], Error> {
    b.get(at..at.wrapping_add(N))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt!("cut short at offset {at} ({} bytes)", b.len()))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, Error> {
    b.get(at..at.wrapping_add(4))
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| corrupt!("cut short at offset {at} ({} bytes)", b.len()))
}

/// A NUL-terminated string at `at` (at most 256 bytes, as the
/// specification limits them); returns it and the offset after the NUL.
fn cstr<'b>(b: &'b [u8], at: usize, what: &str) -> Result<(&'b [u8], usize), Error> {
    let rest = b.get(at..).unwrap_or_default();
    match rest.iter().take(257).position(|&c| c == 0) {
        Some(n) => Ok((&rest[..n], at + n + 1)),
        None => Err(corrupt!("{what} at offset {at} has no terminating NUL within 256 bytes")),
    }
}

/// The data block checksum of [MS-CAB] ("Checksum Method"): the 32-bit
/// little-endian words XORed together, the 1-3 bytes left over taken as
/// one more word (the first of them in the highest position), seeded.
pub fn checksum(data: &[u8], seed: u32) -> u32 {
    let mut csum = seed;
    let mut words = data.chunks_exact(4);
    for w in &mut words {
        csum ^= u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
    }
    let mut ul = 0u32;
    for &b in words.remainder() {
        ul = (ul << 8) | u32::from(b);
    }
    csum ^ ul
}

/// Largest uncompressed data block.
const MAX_BLOCK: usize = 32768;

impl<'a> Cabinet<'a> {
    /// Reads the header, the folders and the file list of `data`.
    pub fn open(data: &'a [u8]) -> Result<Cabinet<'a>, Error> {
        let header = Header::parse(data)?;
        let size = header.size as usize;
        if size > data.len() {
            return Err(corrupt!(
                "the header says {size} bytes (offset 8), the file has {}",
                data.len()
            ));
        }
        let data = &data[..size];
        if !header.known_version() {
            return Err(Error::Unsupported(alloc::format!(
                "format version {}.{} (want 1.3)",
                header.version >> 8,
                header.version & 0xff
            )));
        }
        let mut at = Header::SIZE;
        let mut reserve = Reserve::default();
        if header.flags & Header::RESERVES != 0 {
            reserve = Reserve::parse(array_at(data, at)?);
            at += Reserve::SIZE + usize::from(reserve.header);
        }
        if header.flags & Header::PREVIOUS != 0 {
            at = cstr(data, at, "the previous cabinet's name")?.1;
            at = cstr(data, at, "the previous disk's name")?.1;
        }
        if header.flags & Header::NEXT != 0 {
            at = cstr(data, at, "the next cabinet's name")?.1;
            at = cstr(data, at, "the next disk's name")?.1;
        }
        let mut folders = Vec::new();
        folders
            .try_reserve_exact(usize::from(header.folders))
            .map_err(|_| Error::OutOfMemory(header.folders.into()))?;
        for i in 0..header.folders {
            let folder = Folder::parse(array_at(data, at)?);
            if folder.data_offset as usize > data.len() {
                return Err(corrupt!(
                    "folder {i} (offset {at}): data at {}, past the end ({} bytes)",
                    folder.data_offset,
                    data.len()
                ));
            }
            folders.push(folder);
            at += Folder::SIZE + usize::from(reserve.folder);
        }
        let mut files = Vec::new();
        files
            .try_reserve_exact(usize::from(header.files))
            .map_err(|_| Error::OutOfMemory(header.files.into()))?;
        let mut at = header.files_at as usize;
        for i in 0..header.files {
            let entry = Entry::parse(array_at(data, at)?);
            let (raw, next) = cstr(data, at + Entry::SIZE, "a file name")?;
            let Entry { size, offset, folder, date, time, attributes } = entry;
            let name = if attributes & CabFile::NAME_IS_UTF != 0 || raw.is_ascii() {
                String::from_utf8_lossy(raw).into_owned()
            } else {
                raw.iter().map(|&c| char::from(c)).collect()
            };
            if folder >= Entry::CONTINUED {
                return Err(Error::Unsupported(alloc::format!(
                    "file {i} ({name}) continues from or into another cabinet (folder {folder:#x})"
                )));
            }
            if folder >= header.folders {
                return Err(corrupt!("file {i} ({name}): folder {folder} of {}", header.folders));
            }
            files.push(CabFile { name, size, offset, folder, date, time, attributes });
            at = next;
        }
        Ok(Cabinet {
            data,
            data_reserve: reserve.block.into(),
            folders,
            files,
            set_id: header.set_id,
            index: header.index,
        })
    }

    /// The uncompressed data of folder `index`, all its blocks.
    pub fn folder_data(&self, index: usize) -> Result<Vec<u8>, Error> {
        let Some(f) = self.folders.get(index) else {
            return Err(corrupt!("folder {index} of {}", self.folders.len()));
        };
        let mut unpacker =
            Unpacker::new(f.compression).map_err(|e| e.at(format_args!("folder {index}")))?;
        // First pass: the blocks' places and sizes, all checked.
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(usize::from(f.blocks))
            .map_err(|_| Error::OutOfMemory(f.blocks.into()))?;
        let mut at = f.data_offset as usize;
        let mut total = 0usize;
        for b in 0..f.blocks {
            let block = Block::parse(array_at(self.data, at)?);
            let start = at + Block::SIZE + self.data_reserve;
            let end = start + usize::from(block.packed);
            let whole = (|| {
                let (Some(head), Some(data)) =
                    (self.data.get(at..start), self.data.get(start..end))
                else {
                    return Err(corrupt!(
                        "{} bytes past the end ({} bytes)",
                        block.packed,
                        self.data.len()
                    ));
                };
                unpacker.accepts(&block)?;
                block.check(head, data)
            })();
            whole.map_err(|e| e.at(format_args!("folder {index} block {b} (offset {at})")))?;
            blocks.push((at, start, end, usize::from(block.unpacked)));
            total += usize::from(block.unpacked);
            at = end;
        }
        let mut out = Vec::new();
        out.try_reserve_exact(total).map_err(|_| Error::OutOfMemory(total as u64))?;
        for (b, &(at, start, end, size)) in blocks.iter().enumerate() {
            unpacker
                .block(&self.data[start..end], size, &mut out)
                .map_err(|e| e.at(format_args!("folder {index} block {b} (offset {at})")))?;
        }
        Ok(out)
    }

    /// File `i`'s range in its folder's data, checked.
    fn range(&self, i: usize, folder_len: usize) -> Result<core::ops::Range<usize>, Error> {
        let f = &self.files[i];
        let start = f.offset as usize;
        let end = start.saturating_add(f.size as usize);
        if end > folder_len {
            return Err(corrupt!(
                "file {} at {start}..{end} of folder {}, which has {folder_len} bytes",
                f.name,
                f.folder
            ));
        }
        Ok(start..end)
    }

    /// The bytes of file `i` (decompresses its whole folder: use
    /// [`Self::extract_all`] for many files).
    pub fn extract(&self, i: usize) -> Result<Vec<u8>, Error> {
        let Some(f) = self.files.get(i) else {
            return Err(corrupt!("file {i} of {}", self.files.len()));
        };
        let data = self.folder_data(usize::from(f.folder))?;
        let r = self.range(i, data.len())?;
        Ok(data[r].to_vec())
    }

    /// Calls `each(file, bytes)` for every file, decompressing each folder
    /// once; stops at the first error.
    pub fn extract_all<E>(
        &self,
        mut each: impl FnMut(&CabFile, &[u8]) -> Result<(), E>,
    ) -> Result<(), ExtractError<E>> {
        for folder in 0..self.folders.len() {
            if !self.files.iter().any(|f| usize::from(f.folder) == folder) {
                continue;
            }
            let data = self.folder_data(folder).map_err(ExtractError::Cab)?;
            for (i, f) in self.files.iter().enumerate() {
                if usize::from(f.folder) == folder {
                    let r = self.range(i, data.len()).map_err(ExtractError::Cab)?;
                    each(f, &data[r]).map_err(ExtractError::Caller)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
