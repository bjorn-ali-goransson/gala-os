//! PE32+ image parsing, written from Microsoft's public "PE Format"
//! specification. Only parses and validates; mapping is done by the loader.
//! Image sections also take 32-bit (PE32, i386) images, as 64-bit Windows
//! maps them (WOW64, IL-only .NET assemblies); processes run only PE32+.
//! Machines: x64 (AMD64), x86 (I386) and ARM64; which an executable may
//! be is the architecture's (`platform::runs_machine`: x86-64 runs x64 and,
//! through WOW64, x86; aarch64 runs ARM64, and x64 through its x86-64
//! interpreter).

use core::fmt;

pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x14c;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;
/// The optional header's Subsystem of a console program; a GUI one's is 2.
pub const IMAGE_SUBSYSTEM_WINDOWS_CUI: u16 = 3;
const PE32_MAGIC: u16 = 0x10b;
const PE32_PLUS_MAGIC: u16 = 0x20b;
const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
const IMAGE_FILE_DLL: u16 = 0x2000;
const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;
const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;

pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub const DIRECTORY_IMPORT: usize = 1;
/// `.pdata`: the functions of the image and where their unwind data is.
pub const DIRECTORY_EXCEPTION: usize = 3;
pub const DIRECTORY_BASERELOC: usize = 5;

const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
const IMAGE_REL_BASED_DIR64: u16 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeError {
    Empty,
    Truncated,
    BadDosSignature,
    BadPeSignature,
    UnsupportedMachine(u16),
    NotPe32Plus,
    NotExecutable,
    BadAlignment,
    SectionOutOfBounds,
    BadRelocation,
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

fn u16_at(d: &[u8], off: usize) -> Result<u16, PeError> {
    let b = d.get(off..off + 2).ok_or(PeError::Truncated)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(d: &[u8], off: usize) -> Result<u32, PeError> {
    let b = d.get(off..off + 4).ok_or(PeError::Truncated)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(d: &[u8], off: usize) -> Result<u64, PeError> {
    Ok(u64::from(u32_at(d, off)?) | u64::from(u32_at(d, off + 4)?) << 32)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section {
    pub name: [u8; 8],
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

impl Section {
    pub fn name(&self) -> &str {
        let len = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        core::str::from_utf8(&self.name[..len]).unwrap_or("?")
    }

    /// Bytes of the section in memory (virtual size, or raw size if 0).
    pub fn memory_size(&self) -> u32 {
        if self.virtual_size == 0 { self.raw_size } else { self.virtual_size }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataDirectory {
    pub rva: u32,
    pub size: u32,
}

/// A validated PE32+ executable image.
#[derive(Debug)]
pub struct PeImage<'a> {
    data: &'a [u8],
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub entry_rva: u32,
    pub section_alignment: u32,
    pub subsystem: u16,
    /// (MajorSubsystemVersion, MinorSubsystemVersion)
    pub subsystem_version: (u16, u16),
    pub stack_reserve: u64,
    pub stack_commit: u64,
    directories: [DataDirectory; 16],
    section_table: usize,
    section_count: usize,
    pub is_dll: bool,
    /// Whether the image can be loaded away from `image_base`.
    pub relocatable: bool,
    /// A 32-bit (PE32, x86) image: an executable runs through WOW64
    /// (ARCHITECTURE "Plan: WOW64").
    pub pe32: bool,
    /// The COFF header's machine (AMD64, I386 or ARM64).
    pub machine: u16,
    /// IMAGE_FILE_LARGE_ADDRESS_AWARE: a 32-bit process may use addresses
    /// up to 4 GiB rather than 2.
    pub large_address_aware: bool,
}

impl<'a> PeImage<'a> {
    /// Parses an executable (.exe) image of a machine this architecture
    /// runs (`platform::runs_machine`).
    pub fn parse(data: &'a [u8]) -> Result<Self, PeError> {
        let image = Self::parse_image(data)?;
        if image.is_dll {
            return Err(PeError::NotExecutable);
        }
        if !super::platform::runs_machine(image.machine) {
            return Err(PeError::UnsupportedMachine(image.machine));
        }
        Ok(image)
    }

    /// Parses any image (executable or DLL), as for SEC_IMAGE sections.
    pub fn parse_image(data: &'a [u8]) -> Result<Self, PeError> {
        Self::parse_headers(data, data.len())
    }

    /// Parses an image from its headers alone (`data` holds at least
    /// SizeOfHeaders bytes) in a file of `file_len` bytes, which bound the
    /// sections' raw data: what an image layout built from the file a
    /// page at a time needs (`section::ImageLayout`). Its sections' data
    /// is then not in `data` (`section_data`, `lay_out` are for whole
    /// files).
    pub fn parse_headers(data: &'a [u8], file_len: usize) -> Result<Self, PeError> {
        // An empty file is no image, and its answer is not the one for a
        // file that merely does not start with "MZ": Windows refuses it
        // with STATUS_INVALID_FILE_FOR_SECTION (measured, `loader_test`;
        // LoadLibraryW reports it as ERROR_BAD_EXE_FORMAT).
        if file_len == 0 {
            return Err(PeError::Empty);
        }
        if data.get(0..2) != Some(b"MZ") {
            return Err(PeError::BadDosSignature);
        }
        let pe = u32_at(data, 0x3c)? as usize;
        if data.get(pe..pe + 4) != Some(b"PE\0\0") {
            return Err(PeError::BadPeSignature);
        }
        let coff = pe + 4;
        let machine = u16_at(data, coff)?;
        if ![IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_ARM64]
            .contains(&machine)
        {
            return Err(PeError::UnsupportedMachine(machine));
        }
        let section_count = usize::from(u16_at(data, coff + 2)?);
        let optional_size = usize::from(u16_at(data, coff + 16)?);
        let characteristics = u16_at(data, coff + 18)?;
        if characteristics & IMAGE_FILE_EXECUTABLE_IMAGE == 0 {
            return Err(PeError::NotExecutable);
        }
        let is_dll = characteristics & IMAGE_FILE_DLL != 0;
        let relocs_stripped = characteristics & IMAGE_FILE_RELOCS_STRIPPED != 0;

        let opt = coff + 20;
        // PE32 has a 4-byte ImageBase and stack/heap sizes and BaseOfData,
        // so its data directories start at +96 rather than +112.
        let pe32 = match (u16_at(data, opt)?, machine) {
            (PE32_PLUS_MAGIC, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64) => false,
            (PE32_MAGIC, IMAGE_FILE_MACHINE_I386) => true,
            _ => return Err(PeError::NotPe32Plus),
        };
        let entry_rva = u32_at(data, opt + 16)?;
        let image_base =
            if pe32 { u64::from(u32_at(data, opt + 28)?) } else { u64_at(data, opt + 24)? };
        let section_alignment = u32_at(data, opt + 32)?;
        let file_alignment = u32_at(data, opt + 36)?;
        let size_of_image = u32_at(data, opt + 56)?;
        let size_of_headers = u32_at(data, opt + 60)?;
        let subsystem = u16_at(data, opt + 68)?;
        let subsystem_version = (u16_at(data, opt + 48)?, u16_at(data, opt + 50)?);
        let (stack_reserve, stack_commit, dirs_at) = if pe32 {
            (u64::from(u32_at(data, opt + 72)?), u64::from(u32_at(data, opt + 76)?), opt + 96)
        } else {
            (u64_at(data, opt + 72)?, u64_at(data, opt + 80)?, opt + 112)
        };
        let dir_count = (u32_at(data, dirs_at - 4)? as usize).min(16);
        let mut directories = [DataDirectory::default(); 16];
        for (i, dir) in directories.iter_mut().enumerate().take(dir_count) {
            let off = dirs_at + 8 * i;
            *dir = DataDirectory { rva: u32_at(data, off)?, size: u32_at(data, off + 4)? };
        }

        // We map pages directly, so sections must be page-aligned.
        if !section_alignment.is_power_of_two()
            || section_alignment < 4096
            || !file_alignment.is_power_of_two()
            || !image_base.is_multiple_of(u64::from(section_alignment))
        {
            return Err(PeError::BadAlignment);
        }
        if size_of_headers as usize > data.len() || size_of_headers > size_of_image {
            return Err(PeError::Truncated);
        }

        let mut image = PeImage {
            data,
            image_base,
            size_of_image,
            size_of_headers,
            entry_rva,
            section_alignment,
            subsystem,
            subsystem_version,
            stack_reserve,
            stack_commit,
            directories,
            section_table: opt + optional_size,
            section_count,
            is_dll,
            relocatable: false,
            pe32,
            machine,
            large_address_aware: characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE != 0,
        };
        let mut prev_end = size_of_headers;
        for i in 0..section_count {
            let s = image.section(i)?;
            let end = s
                .virtual_address
                .checked_add(s.memory_size())
                .ok_or(PeError::SectionOutOfBounds)?;
            let raw_end =
                s.raw_offset.checked_add(s.raw_size).ok_or(PeError::SectionOutOfBounds)?;
            if !s.virtual_address.is_multiple_of(section_alignment)
                || s.virtual_address < prev_end
                || end > size_of_image
                || raw_end as usize > file_len
            {
                return Err(PeError::SectionOutOfBounds);
            }
            prev_end = end;
        }
        if entry_rva >= size_of_image {
            return Err(PeError::SectionOutOfBounds);
        }
        // Only IMAGE_FILE_RELOCS_STRIPPED pins an image to its base: one
        // without a relocation directory simply has nothing to fix up (PE
        // format docs; lld omits an empty .reloc).
        image.relocatable = !relocs_stripped;
        Ok(image)
    }

    fn section(&self, i: usize) -> Result<Section, PeError> {
        let off = self.section_table + 40 * i;
        let raw = self.data.get(off..off + 40).ok_or(PeError::Truncated)?;
        let mut name = [0; 8];
        name.copy_from_slice(&raw[..8]);
        Ok(Section {
            name,
            virtual_size: u32_at(raw, 8)?,
            virtual_address: u32_at(raw, 12)?,
            raw_size: u32_at(raw, 16)?,
            raw_offset: u32_at(raw, 20)?,
            characteristics: u32_at(raw, 36)?,
        })
    }

    /// Sections in table order (validated by `parse`).
    pub fn sections(&self) -> impl Iterator<Item = Section> + '_ {
        (0..self.section_count).filter_map(|i| self.section(i).ok())
    }

    pub fn directory(&self, index: usize) -> DataDirectory {
        self.directories.get(index).copied().unwrap_or_default()
    }

    pub fn headers(&self) -> &'a [u8] {
        &self.data[..self.size_of_headers as usize]
    }

    /// File bytes of `section` (at most `raw_size`, clipped to its memory size).
    pub fn section_data(&self, section: &Section) -> &'a [u8] {
        let len = section.raw_size.min(section.memory_size()) as usize;
        let start = section.raw_offset as usize;
        &self.data[start..start + len]
    }

    pub fn has_imports(&self) -> bool {
        self.directory(DIRECTORY_IMPORT).size != 0
    }
}

impl PeImage<'_> {
    /// Copies headers and sections to their RVAs in `out` (`SizeOfImage`
    /// bytes, the rest is zeroed).
    pub fn lay_out(&self, out: &mut [u8]) {
        out.fill(0);
        let headers = self.headers();
        out[..headers.len()].copy_from_slice(headers);
        for s in self.sections() {
            let data = self.section_data(&s);
            let start = s.virtual_address as usize;
            out[start..start + data.len()].copy_from_slice(data);
        }
    }
}

/// The RVA of export `name` in a laid-out image (`image` = SizeOfImage
/// bytes as mapped). Forwarders are returned as their RVA too. A name
/// whose ordinal is past NumberOfFunctions, or whose slot holds RVA 0
/// (the linker's mark for an ordinal with no export), is no export.
pub fn find_export(image: &[u8], name: &[u8]) -> Option<u32> {
    let u32_at = |off: usize| -> Option<u32> {
        Some(u32::from_le_bytes(image.get(off..off.checked_add(4)?)?.try_into().ok()?))
    };
    let pe = u32_at(0x3c)? as usize;
    // DataDirectory[0]: after a PE32+ optional header's 112 bytes, a PE32
    // one's 96 (32-bit images: the WOW64 ntdll and wow64.dll's peers).
    let directories = if u32_at(pe + 24)? & 0xffff == u32::from(PE32_MAGIC) { 96 } else { 112 };
    let dir = u32_at(pe + 24 + directories)? as usize;
    if dir == 0 {
        return None;
    }
    let function_count = u32_at(dir + 20)? as usize;
    let count = u32_at(dir + 24)? as usize;
    let functions = u32_at(dir + 28)? as usize;
    let names = u32_at(dir + 32)? as usize;
    let ordinals = u32_at(dir + 36)? as usize;
    for i in 0..count {
        let s = u32_at(names + 4 * i)? as usize;
        let text = image.get(s..)?;
        let end = text.iter().position(|&b| b == 0)?;
        if &text[..end] == name {
            let o = ordinals + 2 * i;
            let ordinal = usize::from(u16::from_le_bytes(image.get(o..o + 2)?.try_into().ok()?));
            if ordinal >= function_count {
                return None;
            }
            return u32_at(functions + 4 * ordinal).filter(|&rva| rva != 0);
        }
    }
    None
}

/// The exception directory (`.pdata`) of an image somewhere in memory,
/// and the size of one of its entries. `read` fills a buffer from an
/// offset into the image and says whether it could, so this works on an
/// image mapped in a program without copying it anywhere: only the five
/// header fields it needs are read.
///
/// `None` where it is not an image, where the machine keeps no such
/// table (a 32-bit x86 image carries its unwind data in its code, not in
/// a directory) or where the image has none.
///
/// Reading a data directory is reading the image's own table of
/// contents, which the loader reads too; nothing here reads code
/// (CLEAN_ROOM).
pub fn exception_directory(
    read: impl Fn(u64, &mut [u8]) -> bool,
) -> Option<(DataDirectory, usize)> {
    let u16_of = |off: u64| {
        let mut b = [0u8; 2];
        read(off, &mut b).then(|| u16::from_le_bytes(b))
    };
    let u32_of = |off: u64| {
        let mut b = [0u8; 4];
        read(off, &mut b).then(|| u32::from_le_bytes(b))
    };
    let mut mz = [0u8; 2];
    if !read(0, &mut mz) || &mz != b"MZ" {
        return None;
    }
    let pe = u64::from(u32_of(0x3c)?);
    let mut sig = [0u8; 4];
    if !read(pe, &mut sig) || &sig != b"PE\0\0" {
        return None;
    }
    // x64's RUNTIME_FUNCTION is {begin, end, unwind}, ARM64's is
    // {begin, unwind}.
    let step = match u16_of(pe + 4)? {
        IMAGE_FILE_MACHINE_AMD64 => 12,
        IMAGE_FILE_MACHINE_ARM64 => 8,
        _ => return None,
    };
    // The optional header is at pe + 4 + 20; a PE32+ one's data
    // directories start 112 bytes into it, a PE32 one's 96 (as
    // `find_export` reads them).
    let opt = pe + 24;
    let dirs_at = opt + if u16_of(opt)? == PE32_MAGIC { 96 } else { 112 };
    if (u32_of(dirs_at - 4)? as usize) <= DIRECTORY_EXCEPTION {
        return None;
    }
    let at = dirs_at + 8 * DIRECTORY_EXCEPTION as u64;
    let dir = DataDirectory { rva: u32_of(at)?, size: u32_of(at + 4)? };
    (dir.rva != 0 && dir.size as usize >= step).then_some((dir, step))
}

/// The function `rva` is in, as the exception directory bounds it below:
/// the `begin` of the entry whose range holds it, or `None` where no
/// entry does (a thunk the linker left out of the table, an address in
/// data).
///
/// The table is sorted by `begin`, so this is a binary search: about
/// seventeen reads of four bytes for a table of a hundred thousand
/// entries, rather than a copy of the whole table into the kernel. On
/// x64 an entry carries its own `end`; on ARM64 the next entry's `begin`
/// bounds it, and the last entry is bounded by the directory alone.
///
/// A chained entry (UNW_FLAG_CHAININFO, a fragment of a function placed
/// elsewhere) is not followed to its parent: the lower bound of the
/// entry is the address an instrument can be pointed at, which is what
/// this answers.
pub fn function_at(
    dir: DataDirectory,
    step: usize,
    rva: u32,
    read: impl Fn(u64, &mut [u8]) -> bool,
) -> Option<u32> {
    let count = dir.size as usize / step;
    let word = |at: u64| {
        let mut b = [0u8; 4];
        read(at, &mut b).then(|| u32::from_le_bytes(b))
    };
    let entry = |i: usize| u64::from(dir.rva) + (i * step) as u64;
    // The first entry that starts after `rva`.
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if word(entry(mid))? <= rva {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let i = lo.checked_sub(1)?;
    let begin = word(entry(i))?;
    let inside = if step == 12 {
        rva < word(entry(i) + 4)?
    } else {
        i + 1 >= count || rva < word(entry(i + 1))?
    };
    inside.then_some(begin)
}

/// Applies base relocations to a loaded image (`image` is the whole image in
/// memory, `SizeOfImage` bytes) that was placed `delta` bytes away from its
/// preferred base.
pub fn apply_relocations(
    image: &mut [u8],
    reloc: DataDirectory,
    delta: u64,
) -> Result<(), PeError> {
    if delta == 0 || reloc.size == 0 {
        return Ok(());
    }
    let start = reloc.rva as usize;
    let end = start.checked_add(reloc.size as usize).ok_or(PeError::BadRelocation)?;
    let mut block = start;
    while block + 8 <= end {
        let page = u32_at(image, block).map_err(|_| PeError::BadRelocation)? as usize;
        let size = u32_at(image, block + 4).map_err(|_| PeError::BadRelocation)? as usize;
        if size < 8 || block + size > end {
            return Err(PeError::BadRelocation);
        }
        for entry in (block + 8..block + size).step_by(2) {
            let e = u16_at(image, entry).map_err(|_| PeError::BadRelocation)?;
            let (kind, offset) = (e >> 12, usize::from(e & 0xfff));
            match kind {
                IMAGE_REL_BASED_ABSOLUTE => {}
                // PE32 images: 32-bit addresses (the delta's low half).
                IMAGE_REL_BASED_HIGHLOW => {
                    let at = page + offset;
                    let slot = image.get_mut(at..at + 4).ok_or(PeError::BadRelocation)?;
                    let value =
                        u32::from_le_bytes(slot.try_into().map_err(|_| PeError::BadRelocation)?);
                    slot.copy_from_slice(&value.wrapping_add(delta as u32).to_le_bytes());
                }
                IMAGE_REL_BASED_DIR64 => {
                    let at = page + offset;
                    let slot = image.get_mut(at..at + 8).ok_or(PeError::BadRelocation)?;
                    let value =
                        u64::from_le_bytes(slot.try_into().map_err(|_| PeError::BadRelocation)?);
                    slot.copy_from_slice(&value.wrapping_add(delta).to_le_bytes());
                }
                _ => return Err(PeError::BadRelocation),
            }
        }
        block += size;
    }
    Ok(())
}

/// Page `page_rva` (4 KiB) of a laid-out `image` relocated by `delta`,
/// into `out`: the page's bytes with every relocation that touches it
/// applied, computed from the unrelocated image (an entry that crosses
/// into the next page is written in both pages, each its own bytes).
/// The same result as `apply_relocations` on the whole image, a page at a
/// time, so a large image is never copied whole. With `index` (from
/// `relocation_index`), only the page's block and the one before are
/// read; without, the whole table is walked (fine for small images: a
/// 340 MB DLL has 80 000 pages and a table of several MB).
/// The mapped header of an image loaded `delta` away from its preferred
/// base names where it is: its OptionalHeader.ImageBase is moved by
/// `delta`. Measured on Windows 11 25H2 for both kinds: a PE32 DLL in a
/// WOW64 process (testdll32 at 0x74ca0000 instead of 0x400000) and PE32+
/// DLLs (kernel32, ntdll, advapi32: 0x180000000 in the file, their real
/// base in memory).
fn rebase_header(page: &mut [u8; 4096], delta: u64) {
    let Some(&[a, b, c, d]) = page.get(0x3c..0x40) else { return };
    let nt = u32::from_le_bytes([a, b, c, d]) as usize;
    let Some(magic) = page.get(nt + 24..nt + 26) else { return };
    // OptionalHeader.ImageBase: a u32 at +28 in PE32, a u64 at +24 in PE32+.
    match magic {
        [0x0b, 0x01] => {
            if let Some(slot) = page.get_mut(nt + 24 + 28..nt + 24 + 32) {
                let old = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]);
                slot.copy_from_slice(&old.wrapping_add(delta as u32).to_le_bytes());
            }
        }
        [0x0b, 0x02] => {
            if let Some(slot) = page.get_mut(nt + 24 + 24..nt + 24 + 32) {
                let mut b = [0u8; 8];
                b.copy_from_slice(slot);
                slot.copy_from_slice(&u64::from_le_bytes(b).wrapping_add(delta).to_le_bytes());
            }
        }
        _ => {}
    }
}

pub fn relocate_page(
    image: &[u8],
    reloc: DataDirectory,
    delta: u64,
    page_rva: usize,
    out: &mut [u8; 4096],
    index: Option<&[u32]>,
) -> Result<(), PeError> {
    let page_end = page_rva + out.len();
    let have = image.len().min(page_end).saturating_sub(page_rva);
    out[..have].copy_from_slice(&image[page_rva..page_rva + have]);
    out[have..].fill(0);
    let value = |at: usize, b: &mut [u8]| {
        b.copy_from_slice(image.get(at..at + b.len()).ok_or(PeError::BadRelocation)?);
        Ok(())
    };
    relocate_page_contents(image, reloc, delta, page_rva, out, index, &value)
}

/// Reads the unrelocated image at an RVA into a buffer (relocations).
pub type ImageReader<'a> = dyn Fn(usize, &mut [u8]) -> Result<(), PeError> + 'a;

/// `relocate_page` of a page whose unrelocated contents are already in
/// `out`, with the relocation table on its own (`table`: the directory's
/// bytes, offsets in `index` relative to its start) and `value(rva, buf)`
/// reading the unrelocated image (an entry may straddle the page's
/// edge: its value is read whole, then the page's part written).
pub fn relocate_in_place(
    table: &[u8],
    delta: u64,
    page_rva: usize,
    out: &mut [u8; 4096],
    index: Option<&[u32]>,
    value: &ImageReader<'_>,
) -> Result<(), PeError> {
    let reloc = DataDirectory { rva: 0, size: table.len() as u32 };
    relocate_page_contents(table, reloc, delta, page_rva, out, index, value)
}

/// SizeOfHeaders of the image whose first bytes are `data` (None if they
/// do not reach it).
pub fn size_of_headers(data: &[u8]) -> Option<usize> {
    let pe = u32_at(data, 0x3c).ok()? as usize;
    Some(u32_at(data, pe + 4 + 20 + 60).ok()? as usize)
}

/// The relocations of page `page_rva` applied to `out` (the table at
/// `reloc` in `image`).
fn relocate_page_contents(
    image: &[u8],
    reloc: DataDirectory,
    delta: u64,
    page_rva: usize,
    out: &mut [u8; 4096],
    index: Option<&[u32]>,
    value: &ImageReader<'_>,
) -> Result<(), PeError> {
    if delta == 0 || reloc.size == 0 {
        return Ok(());
    }
    if page_rva == 0 {
        rebase_header(out, delta);
    }
    let start = reloc.rva as usize;
    let end = start.checked_add(reloc.size as usize).ok_or(PeError::BadRelocation)?;
    if let Some(index) = index {
        let page = page_rva / 4096;
        let previous = page.checked_sub(1).and_then(|p| index.get(p));
        for &at in [previous, index.get(page)].into_iter().flatten() {
            if at != NO_BLOCK {
                apply_block(image, start + at as usize, end, delta, page_rva, out, value)?;
            }
        }
        return Ok(());
    }
    let mut block = start;
    while block + 8 <= end {
        block = apply_block(image, block, end, delta, page_rva, out, value)?;
    }
    Ok(())
}

/// `relocation_index`'s "no block for this page".
pub const NO_BLOCK: u32 = u32::MAX;

/// Calls `f(page, offset)` for each relocation block (its page RVA and its
/// offset in the table).
pub fn relocation_blocks(
    image: &[u8],
    reloc: DataDirectory,
    mut f: impl FnMut(usize, u32),
) -> Result<(), PeError> {
    let start = reloc.rva as usize;
    let end = start.checked_add(reloc.size as usize).ok_or(PeError::BadRelocation)?;
    let mut block = start;
    while block + 8 <= end {
        let page = u32_at(image, block).map_err(|_| PeError::BadRelocation)? as usize;
        let size = u32_at(image, block + 4).map_err(|_| PeError::BadRelocation)? as usize;
        if size < 8 || block + size > end {
            return Err(PeError::BadRelocation);
        }
        f(page, (block - start) as u32);
        block += size;
    }
    Ok(())
}

/// Calls `f(page)` with the index of every page that relocating by a
/// non-zero delta writes into: each entry's own page, and the page after
/// it when the entry's bytes cross into it. (An ABSOLUTE entry is padding
/// and writes nothing.) A page never named holds the same bytes at every
/// base, but for page 0, whose header names the base (`rebase_header`).
///
/// The callers share the pages it does not name, so a page left out that
/// relocation does write would be shown with the wrong bytes; one named
/// too many costs a frame.
pub fn relocated_pages(
    image: &[u8],
    reloc: DataDirectory,
    mut f: impl FnMut(usize),
) -> Result<(), PeError> {
    let start = reloc.rva as usize;
    let end = start.checked_add(reloc.size as usize).ok_or(PeError::BadRelocation)?;
    let mut block = start;
    while block + 8 <= end {
        let page = u32_at(image, block).map_err(|_| PeError::BadRelocation)? as usize;
        let size = u32_at(image, block + 4).map_err(|_| PeError::BadRelocation)? as usize;
        if size < 8 || block + size > end {
            return Err(PeError::BadRelocation);
        }
        for entry in (block + 8..block + size).step_by(2) {
            let e = u16_at(image, entry).map_err(|_| PeError::BadRelocation)?;
            let (kind, offset) = (e >> 12, usize::from(e & 0xfff));
            let width = match kind {
                IMAGE_REL_BASED_ABSOLUTE => continue,
                IMAGE_REL_BASED_HIGHLOW => 4,
                IMAGE_REL_BASED_DIR64 => 8,
                _ => return Err(PeError::BadRelocation),
            };
            let (first, last) = ((page + offset) / 4096, (page + offset + width - 1) / 4096);
            f(first);
            if last != first {
                f(last);
            }
        }
        block += size;
    }
    Ok(())
}

/// Applies the block at `block` to `out` (page `page_rva`, its contents
/// still unrelocated) if it is this page's or the one before (entries
/// crossing in); returns the next block's offset.
///
/// An entry inside the page changes it in place. Only one that crosses
/// the page's edge reads its value through `value`: a page of pointers
/// has 512 entries, and a browser's start relocates thousands of pages.
fn apply_block(
    image: &[u8],
    block: usize,
    end: usize,
    delta: u64,
    page_rva: usize,
    out: &mut [u8; 4096],
    value: &ImageReader<'_>,
) -> Result<usize, PeError> {
    let page = u32_at(image, block).map_err(|_| PeError::BadRelocation)? as usize;
    let size = u32_at(image, block + 4).map_err(|_| PeError::BadRelocation)? as usize;
    if size < 8 || block + size > end {
        return Err(PeError::BadRelocation);
    }
    if page != page_rva && page + PAGE != page_rva {
        return Ok(block + size);
    }
    let entries = image.get(block + 8..block + size).ok_or(PeError::BadRelocation)?;
    for entry in entries.as_chunks::<2>().0 {
        let e = u16::from_le_bytes(*entry);
        let (kind, offset) = (e >> 12, usize::from(e & 0xfff));
        let width = match kind {
            IMAGE_REL_BASED_ABSOLUTE => continue,
            IMAGE_REL_BASED_HIGHLOW => 4,
            IMAGE_REL_BASED_DIR64 => 8,
            _ => return Err(PeError::BadRelocation),
        };
        if offset + width > PAGE {
            crossing(page + offset, width, delta, page_rva, out, value)?;
        } else if page == page_rva {
            if width == 8 {
                if let Some(v) = out[offset..].first_chunk_mut::<8>() {
                    *v = u64::from_le_bytes(*v).wrapping_add(delta).to_le_bytes();
                }
            } else if let Some(v) = out[offset..].first_chunk_mut::<4>() {
                *v = u32::from_le_bytes(*v).wrapping_add(delta as u32).to_le_bytes();
            }
        }
    }
    Ok(block + size)
}

/// Bytes of an image's page.
const PAGE: usize = 4096;

/// An entry (`width` bytes at `at`) that reaches over a page's edge: its
/// value read whole, and of the result the bytes in page `page_rva`
/// written.
#[cold]
fn crossing(
    at: usize,
    width: usize,
    delta: u64,
    page_rva: usize,
    out: &mut [u8; PAGE],
    value: &ImageReader<'_>,
) -> Result<(), PeError> {
    let mut v = [0u8; 8];
    value(at, &mut v[..width])?;
    let moved = u64::from_le_bytes(v).wrapping_add(delta).to_le_bytes();
    for (rva, b) in (at..).zip(&moved[..width]) {
        if let Some(byte) = rva.checked_sub(page_rva).and_then(|i| out.get_mut(i)) {
            *byte = *b;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A relocated header names its load address, PE32 and PE32+.
    #[test]
    fn rebased_header() {
        let mut page = [0u8; 4096];
        page[0x3c] = 0x80;
        page[0x80 + 24..0x80 + 26].copy_from_slice(&0x10bu16.to_le_bytes());
        page[0x80 + 52..0x80 + 56].copy_from_slice(&0x40_0000u32.to_le_bytes());
        rebase_header(&mut page, 0x74ca_0000u64.wrapping_sub(0x40_0000));
        assert_eq!(page[0x80 + 52..0x80 + 56], 0x74ca_0000u32.to_le_bytes());
        // PE32+: the 8-byte ImageBase at +24 moves too.
        let mut page = [0u8; 4096];
        page[0x3c] = 0x80;
        page[0x80 + 24..0x80 + 26].copy_from_slice(&0x20bu16.to_le_bytes());
        page[0x80 + 48..0x80 + 56].copy_from_slice(&0x1_8000_0000u64.to_le_bytes());
        rebase_header(&mut page, 0x7ff8_0000_0000u64.wrapping_sub(0x1_8000_0000));
        assert_eq!(page[0x80 + 48..0x80 + 56], 0x7ff8_0000_0000u64.to_le_bytes());
    }

    /// An image laid out in memory the way a program's is: headers at
    /// its base, an exception directory at rva 0x2000 holding `entries`
    /// (begin and, on x64, end), of `machine`.
    fn with_pdata(machine: u16, step: usize, entries: &[(u32, u32)]) -> Vec<u8> {
        let mut image = vec![0u8; 0x4000];
        image[0..2].copy_from_slice(b"MZ");
        image[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        image[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        image[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
        let opt = coff + 20;
        let magic = if machine == IMAGE_FILE_MACHINE_I386 { PE32_MAGIC } else { PE32_PLUS_MAGIC };
        image[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
        let dirs = opt + if magic == PE32_MAGIC { 96 } else { 112 };
        image[dirs - 4..dirs].copy_from_slice(&16u32.to_le_bytes());
        let at = dirs + 8 * DIRECTORY_EXCEPTION;
        image[at..at + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        image[at + 4..at + 8].copy_from_slice(&((entries.len() * step) as u32).to_le_bytes());
        for (i, (begin, end)) in entries.iter().enumerate() {
            let o = 0x2000 + step * i;
            image[o..o + 4].copy_from_slice(&begin.to_le_bytes());
            if step == 12 {
                image[o + 4..o + 8].copy_from_slice(&end.to_le_bytes());
            }
        }
        image
    }

    /// Reads bytes at an offset into an image, as a program's memory is
    /// read: a read past its end fails rather than answering zeroes.
    fn reader(image: &[u8]) -> impl Fn(u64, &mut [u8]) -> bool + '_ {
        move |off: u64, buf: &mut [u8]| {
            let start = off as usize;
            match image.get(start..start.saturating_add(buf.len())) {
                Some(src) => {
                    buf.copy_from_slice(src);
                    true
                }
                None => false,
            }
        }
    }

    /// The function an address is in, out of an x64 image's exception
    /// directory: inside each entry at its first and last byte, and
    /// nothing before the first, in a gap or past the last -- a table
    /// bounds its functions, it does not divide the image between them.
    #[test]
    fn the_function_an_address_is_in() {
        let entries = [(0x1000, 0x1100), (0x1100, 0x1180), (0x1200, 0x1240)];
        let image = with_pdata(IMAGE_FILE_MACHINE_AMD64, 12, &entries);
        let read = reader(&image);
        let (dir, step) = exception_directory(&read).expect("an exception directory");
        assert_eq!((dir.rva, dir.size, step), (0x2000, 36, 12));
        assert_eq!(function_at(dir, step, 0x1000, &read), Some(0x1000));
        assert_eq!(function_at(dir, step, 0x10ff, &read), Some(0x1000));
        assert_eq!(function_at(dir, step, 0x1100, &read), Some(0x1100));
        assert_eq!(function_at(dir, step, 0x117f, &read), Some(0x1100));
        assert_eq!(function_at(dir, step, 0x123f, &read), Some(0x1200));
        assert_eq!(function_at(dir, step, 0x0fff, &read), None);
        assert_eq!(function_at(dir, step, 0x1180, &read), None);
        assert_eq!(function_at(dir, step, 0x1240, &read), None);
    }

    /// An ARM64 entry carries no end, so the next entry's begin bounds
    /// it and the last entry is bounded by the directory alone.
    #[test]
    fn an_arm64_entry_is_bounded_by_the_next() {
        let entries = [(0x1000, 0), (0x1100, 0), (0x1200, 0)];
        let image = with_pdata(IMAGE_FILE_MACHINE_ARM64, 8, &entries);
        let read = reader(&image);
        let (dir, step) = exception_directory(&read).expect("an exception directory");
        assert_eq!(step, 8);
        assert_eq!(function_at(dir, step, 0x10ff, &read), Some(0x1000));
        assert_eq!(function_at(dir, step, 0x11ff, &read), Some(0x1100));
        // Past the last entry's begin there is no bound to fail: the
        // table's own end is where the image's code ends.
        assert_eq!(function_at(dir, step, 0x9999, &read), Some(0x1200));
        assert_eq!(function_at(dir, step, 0x0fff, &read), None);
    }

    /// A 32-bit x86 image keeps its unwind data in its code and names no
    /// exception directory: there is nothing to read, which is not the
    /// same as a table that names no function.
    #[test]
    fn a_32_bit_image_has_no_exception_directory() {
        let image = with_pdata(IMAGE_FILE_MACHINE_I386, 12, &[(0x1000, 0x1100)]);
        assert!(exception_directory(reader(&image)).is_none());
    }

    /// A search whose reads fail answers nothing rather than a wrong
    /// function: an image whose table is not there to be read.
    #[test]
    fn a_table_that_cannot_be_read_names_nothing() {
        let entries = [(0x1000, 0x1100)];
        let image = with_pdata(IMAGE_FILE_MACHINE_AMD64, 12, &entries);
        let read = reader(&image);
        let (mut dir, step) = exception_directory(&read).expect("an exception directory");
        dir.rva = 0x3ffc;
        assert_eq!(function_at(dir, step, 0x1000, &read), None);
    }

    /// Builds a minimal PE32+ image: headers in the first 0x200 bytes,
    /// sections described by (name, rva, vsize, raw bytes, characteristics).
    fn build(sections: &[(&str, u32, u32, &[u8], u32)], entry: u32) -> Vec<u8> {
        let mut d = vec![0u8; 0x200];
        d[0..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        d[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        d[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        d[coff + 2..coff + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        d[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        d[coff + 18..coff + 20].copy_from_slice(&0x22u16.to_le_bytes());
        let opt = coff + 20;
        let put32 =
            |d: &mut Vec<u8>, off: usize, v: u32| d[off..off + 4].copy_from_slice(&v.to_le_bytes());
        d[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        put32(&mut d, opt + 16, entry);
        d[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        put32(&mut d, opt + 32, 0x1000);
        put32(&mut d, opt + 36, 0x200);
        let image_size =
            sections.iter().map(|s| (s.1 + s.2).next_multiple_of(0x1000)).max().unwrap_or(0x1000);
        put32(&mut d, opt + 56, image_size);
        put32(&mut d, opt + 60, 0x200);
        d[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        put32(&mut d, opt + 108, 16);
        let table = opt + 240;
        for (i, (name, rva, vsize, raw, ch)) in sections.iter().enumerate() {
            let s = table + 40 * i;
            let raw_off = d.len() as u32;
            d[s..s + name.len()].copy_from_slice(name.as_bytes());
            put32(&mut d, s + 8, *vsize);
            put32(&mut d, s + 12, *rva);
            put32(&mut d, s + 16, raw.len() as u32);
            put32(&mut d, s + 20, raw_off);
            put32(&mut d, s + 36, *ch);
            d.extend_from_slice(raw);
        }
        d
    }

    #[test]
    fn relocating_a_page_at_a_time() {
        // Three pages of data, a relocation table after them: DIR64 entries
        // in page 0 and 2, one crossing from page 0 into page 1 (offset
        // 0xffc), a HIGHLOW in page 1 and one crossing into page 2, padding
        // (ABSOLUTE).
        let mut image = vec![0u8; 0x4000];
        for (i, b) in image.iter_mut().enumerate().take(0x3000) {
            *b = (i * 7 + i / 256) as u8;
        }
        let mut table = Vec::new();
        let mut block = |page: u32, entries: &[u16]| {
            let size = 8 + 2 * entries.len() as u32;
            table.extend_from_slice(&page.to_le_bytes());
            table.extend_from_slice(&size.to_le_bytes());
            for e in entries {
                table.extend_from_slice(&e.to_le_bytes());
            }
        };
        block(0x0000, &[0xa010, 0xaffc]);
        block(0x1000, &[0x3020, 0x3ffe, 0x0000, 0x0000]);
        block(0x2000, &[0xa7f8, 0xaff8]);
        image[0x3000..0x3000 + table.len()].copy_from_slice(&table);
        let reloc = DataDirectory { rva: 0x3000, size: table.len() as u32 };
        let delta = 0x1234_5678_9abc_u64;
        let mut whole = image.clone();
        apply_relocations(&mut whole, reloc, delta).unwrap();
        for page in 0..4 {
            let mut out = [0u8; 4096];
            relocate_page(&image, reloc, delta, page * 0x1000, &mut out, None).unwrap();
            assert_eq!(&out[..], &whole[page * 0x1000..(page + 1) * 0x1000], "page {page}");
            // The same with the block index.
            let mut index = [NO_BLOCK; 4];
            relocation_blocks(&image, reloc, |p, at| index[p / 4096] = at).unwrap();
            let mut fast = [0u8; 4096];
            relocate_page(&image, reloc, delta, page * 0x1000, &mut fast, Some(&index)).unwrap();
            assert_eq!(fast, out, "page {page} (indexed)");
        }
    }

    /// `relocated_pages` names exactly the pages relocation changes: an
    /// image's two bases share every other page, so one missing would be
    /// shown with the wrong bytes. The expected set is not written down
    /// but found, by relocating each page and comparing.
    #[test]
    fn relocated_pages_are_the_pages_that_change() {
        let mut image = vec![0u8; 0x4000];
        for (i, b) in image.iter_mut().enumerate().take(0x3000) {
            *b = (i * 7 + i / 256) as u8;
        }
        let mut table = Vec::new();
        let mut block = |page: u32, entries: &[u16]| {
            let size = 8 + 2 * entries.len() as u32;
            table.extend_from_slice(&page.to_le_bytes());
            table.extend_from_slice(&size.to_le_bytes());
            for e in entries {
                table.extend_from_slice(&e.to_le_bytes());
            }
        };
        // Page 0: a DIR64 at 0x010, and one at 0xffc whose last four bytes
        // are page 1's only relocated ones (beside padding there). Page 2:
        // a DIR64 ending on its last byte. Page 3: nothing.
        block(0x0000, &[0xa010, 0xaffc]);
        block(0x1000, &[0x0000, 0x0000]);
        block(0x2000, &[0xa7f8, 0xaff8]);
        image[0x3000..0x3000 + table.len()].copy_from_slice(&table);
        let reloc = DataDirectory { rva: 0x3000, size: table.len() as u32 };
        let mut named = [false; 4];
        relocated_pages(&image, reloc, |p| named[p] = true).unwrap();
        let mut changed = [false; 4];
        for (page, changed) in changed.iter_mut().enumerate() {
            let mut out = [0u8; 4096];
            relocate_page(&image, reloc, 0x1234_5678_9abc, page * 0x1000, &mut out, None).unwrap();
            *changed = out[..] != image[page * 0x1000..(page + 1) * 0x1000];
        }
        assert_eq!(named, changed);
        assert_eq!(named, [true, true, true, false]);
        // No table: no page.
        relocated_pages(&image, DataDirectory { rva: 0, size: 0 }, |p| panic!("page {p}")).unwrap();
    }

    const TEXT: u32 = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    const DATA: u32 = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

    #[test]
    fn parses_minimal_image() {
        let d = build(
            &[
                (".text", 0x1000, 3, &[0x90, 0x90, 0xc3], TEXT),
                (".data", 0x2000, 0x10, &[1; 4], DATA),
            ],
            0x1000,
        );
        let pe = PeImage::parse(&d).unwrap();
        assert_eq!(pe.image_base, 0x1_4000_0000);
        assert_eq!(pe.entry_rva, 0x1000);
        assert_eq!(pe.size_of_image, 0x3000);
        assert_eq!(pe.subsystem, 3);
        let s: Vec<_> = pe.sections().collect();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].name(), ".text");
        assert_eq!(pe.section_data(&s[0]), &[0x90, 0x90, 0xc3]);
        assert_eq!(pe.section_data(&s[1]), &[1; 4]);
        assert!(!pe.has_imports());
    }

    #[test]
    fn arm64_images() {
        let mut d = build(&[(".text", 0x1000, 1, &[0xc3], TEXT)], 0x1000);
        d[0x44..0x46].copy_from_slice(&IMAGE_FILE_MACHINE_ARM64.to_le_bytes());
        let image = PeImage::parse_image(&d).unwrap();
        assert_eq!(image.machine, IMAGE_FILE_MACHINE_ARM64);
        assert!(!image.pe32);
        // Run only where the architecture runs ARM64 (aarch64; the host
        // tests are x86-64's).
        assert_eq!(
            PeImage::parse(&d).map(|i| i.machine),
            if crate::nt::platform::runs_machine(IMAGE_FILE_MACHINE_ARM64) {
                Ok(IMAGE_FILE_MACHINE_ARM64)
            } else {
                Err(PeError::UnsupportedMachine(IMAGE_FILE_MACHINE_ARM64))
            }
        );
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(PeImage::parse(b"").unwrap_err(), PeError::Empty);
        assert_eq!(PeImage::parse(b"not an image").unwrap_err(), PeError::BadDosSignature);
        assert_eq!(PeImage::parse(b"MZ").unwrap_err(), PeError::Truncated);
        let mut d = build(&[(".text", 0x1000, 1, &[0xc3], TEXT)], 0x1000);
        d[0x44] = 0x4c; // i386
        assert!(matches!(PeImage::parse(&d), Err(PeError::UnsupportedMachine(_))));
    }

    #[test]
    fn rejects_bad_sections_and_entry() {
        // Overlapping the headers.
        let d = build(&[(".text", 0, 1, &[0xc3], TEXT)], 0);
        assert_eq!(PeImage::parse(&d).unwrap_err(), PeError::SectionOutOfBounds);
        // Unaligned section.
        let d = build(&[(".text", 0x1800, 1, &[0xc3], TEXT)], 0x1800);
        assert_eq!(PeImage::parse(&d).unwrap_err(), PeError::SectionOutOfBounds);
        // Entry outside the image.
        let d = build(&[(".text", 0x1000, 1, &[0xc3], TEXT)], 0x9000);
        assert_eq!(PeImage::parse(&d).unwrap_err(), PeError::SectionOutOfBounds);
        // Raw data beyond the file.
        let mut d = build(&[(".text", 0x1000, 1, &[0xc3], TEXT)], 0x1000);
        let len = d.len();
        d.truncate(len - 1);
        assert_eq!(PeImage::parse(&d).unwrap_err(), PeError::SectionOutOfBounds);
    }

    #[test]
    fn dll_is_not_an_executable() {
        let mut d = build(&[(".text", 0x1000, 1, &[0xc3], TEXT)], 0x1000);
        d[0x44 + 18] = 0x22;
        d[0x44 + 19] = 0x20; // IMAGE_FILE_DLL
        assert_eq!(PeImage::parse(&d).unwrap_err(), PeError::NotExecutable);
    }

    #[test]
    fn dll_parses_as_image_and_lays_out() {
        let mut d = build(
            &[(".text", 0x1000, 3, &[0x90, 0x90, 0xc3], TEXT), (".data", 0x2000, 8, &[7; 4], DATA)],
            0x1000,
        );
        d[0x44 + 19] = 0x20; // IMAGE_FILE_DLL
        let pe = PeImage::parse_image(&d).unwrap();
        assert!(pe.is_dll);
        assert!(pe.relocatable, "no fixups, but not IMAGE_FILE_RELOCS_STRIPPED");
        let mut out = vec![0xffu8; pe.size_of_image as usize];
        pe.lay_out(&mut out);
        assert_eq!(&out[0..2], b"MZ");
        assert_eq!(&out[0x1000..0x1003], &[0x90, 0x90, 0xc3]);
        assert_eq!(out[0x1003], 0, "rest of the page is zero");
        assert_eq!(&out[0x2000..0x2008], &[7, 7, 7, 7, 0, 0, 0, 0]);
    }

    #[test]
    fn finds_exports_by_name() {
        // An export directory at RVA 0x1000 with two names (sorted) and
        // ordinals pointing at swapped functions.
        let mut e = vec![0u8; 0x100];
        let put =
            |e: &mut Vec<u8>, off: usize, v: u32| e[off..off + 4].copy_from_slice(&v.to_le_bytes());
        put(&mut e, 20, 2); // NumberOfFunctions
        put(&mut e, 24, 2); // NumberOfNames
        put(&mut e, 28, 0x1040); // AddressOfFunctions
        put(&mut e, 32, 0x1050); // AddressOfNames
        put(&mut e, 36, 0x1060); // AddressOfNameOrdinals
        put(&mut e, 0x40, 0x2000);
        put(&mut e, 0x44, 0x2010);
        put(&mut e, 0x50, 0x1070);
        put(&mut e, 0x54, 0x1080);
        e[0x60..0x64].copy_from_slice(&[1, 0, 0, 0]); // ordinals 1, 0
        e[0x70..0x74].copy_from_slice(b"Alfa");
        e[0x80..0x84].copy_from_slice(b"Beta");
        let mut d = build(&[(".edata", 0x1000, 0x100, &e, IMAGE_SCN_MEM_READ)], 0x1000);
        let dir0 = 0x44 + 20 + 112;
        d[dir0..dir0 + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        d[dir0 + 4..dir0 + 8].copy_from_slice(&0x100u32.to_le_bytes());
        let pe = PeImage::parse_image(&d).unwrap();
        let mut image = vec![0u8; pe.size_of_image as usize];
        pe.lay_out(&mut image);
        assert_eq!(find_export(&image, b"Alfa"), Some(0x2010));
        assert_eq!(find_export(&image, b"Beta"), Some(0x2000));
        assert_eq!(find_export(&image, b"Gamma"), None);
        assert_eq!(find_export(&image, b"Alf"), None);
        // A name whose slot is RVA 0 (an ordinal with no export) or whose
        // ordinal is past NumberOfFunctions names no export.
        let functions = 0x1000 + 0x40;
        let alfa = image[functions + 4..functions + 8].to_vec();
        image[functions + 4..functions + 8].fill(0);
        assert_eq!(find_export(&image, b"Alfa"), None);
        image[functions + 4..functions + 8].copy_from_slice(&alfa);
        image[0x1000 + 20..0x1000 + 24].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(find_export(&image, b"Alfa"), None, "ordinal 1 of 1 function");
        assert_eq!(find_export(&image, b"Beta"), Some(0x2000));
        image[0x1000 + 20..0x1000 + 24].copy_from_slice(&2u32.to_le_bytes());
        // The same in a PE32 image: its data directories start 16 bytes
        // earlier (no 64-bit ImageBase and stack/heap sizes).
        let opt = 0x44 + 24;
        image[opt..opt + 2].copy_from_slice(&PE32_MAGIC.to_le_bytes());
        image.copy_within(opt + 112..opt + 120, opt + 96);
        image[opt + 112..opt + 120].fill(0);
        assert_eq!(find_export(&image, b"Alfa"), Some(0x2010));
        assert_eq!(find_export(&image, b"Beta"), Some(0x2000));
    }

    #[test]
    fn dir64_and_highlow_relocations() {
        let mut image = vec![0u8; 0x2000];
        image[0x1010..0x1018].copy_from_slice(&0x1_4000_1234u64.to_le_bytes());
        // One block for page 0x1000: DIR64 at +0x10, then ABSOLUTE padding.
        let block: [u8; 12] = {
            let mut b = [0u8; 12];
            b[0..4].copy_from_slice(&0x1000u32.to_le_bytes());
            b[4..8].copy_from_slice(&12u32.to_le_bytes());
            b[8..10].copy_from_slice(&(0xa000u16 | 0x010).to_le_bytes());
            b
        };
        image[0x1800..0x180c].copy_from_slice(&block);
        let dir = DataDirectory { rva: 0x1800, size: 12 };
        apply_relocations(&mut image, dir, 0x1000_0000).unwrap();
        assert_eq!(u64_at(&image, 0x1010).unwrap(), 0x1_5000_1234);
        // HIGHLOW (PE32): the delta's low 32 bits.
        image[0x1020..0x1024].copy_from_slice(&0x0040_1000u32.to_le_bytes());
        image[0x1808..0x180a].copy_from_slice(&0x3020u16.to_le_bytes());
        apply_relocations(&mut image, dir, 0x1_0010_0000).unwrap();
        assert_eq!(u32_at(&image, 0x1020).unwrap(), 0x0050_1000);
        // Unknown relocation type.
        image[0x1808..0x180a].copy_from_slice(&0x5010u16.to_le_bytes());
        assert_eq!(apply_relocations(&mut image, dir, 1), Err(PeError::BadRelocation));
    }

    #[test]
    fn hello_exe_shape() {
        // Shape of user/hello as linked by lld-link (checked by the boot test
        // with the real binary): sections .text/.rdata/.pdata, no imports.
        let d = build(
            &[
                (".text", 0x1000, 0xc3, &[0xc3; 0x200], TEXT),
                (".rdata", 0x2000, 0x68, &[0; 0x200], IMAGE_SCN_MEM_READ),
            ],
            0x10a0,
        );
        let pe = PeImage::parse(&d).unwrap();
        assert_eq!(pe.section_data(&pe.sections().next().unwrap()).len(), 0xc3);
    }
}
