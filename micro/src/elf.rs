//! A Linux program's file: a static ELF64 executable for x86-64 (System V
//! gABI and its x86-64 supplement), at its own address (ET_EXEC) or at
//! ours (a static PIE). It is read in place and never trusted: every
//! field goes through `pe`'s checked readers, and `parse` refuses what
//! the other functions could not compute with.

use crate::pe::{u16_at, u32_at, u64_at};

/// Where a static PIE goes (programs here live below 16 TiB).
const PIE_BASE: u64 = 0x5_5555_4000;
/// Room for every address `parse` accepts.
const TOP: u64 = 1 << 43;
const MAX_HEADERS: u16 = 32;
const HEADER: usize = 56;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;

#[derive(Clone, Copy)]
pub struct Image<'a> {
    file: &'a [u8],
    bias: u64,
    pub entry: u64,
    headers: usize,
    pub count: u16,
}

/// A PT_LOAD segment, where it goes in memory.
#[derive(Clone, Copy)]
pub struct Load {
    pub start: u64,
    pub size: u64,
    offset: u64,
    in_file: u64,
    /// PF_X 1, PF_W 2, PF_R 4.
    pub flags: u32,
}

impl Load {
    /// The first page, and the one past the last.
    pub fn pages(&self) -> (u32, u32) {
        ((self.start >> 12) as u32, ((self.start + self.size + 0xfff) >> 12) as u32)
    }
}

impl<'a> Image<'a> {
    /// The program, or why it cannot run here.
    pub fn parse(file: &'a [u8]) -> Result<Self, &'static str> {
        const SHORT: &str = "the file is cut short";
        // ELFCLASS64, little endian, version 1.
        if file.get(..7) != Some(b"\x7fELF\x02\x01\x01") || u16_at(file, 18) != Some(62) {
            return Err("not an x86-64 ELF file");
        }
        let bias = match u16_at(file, 16) {
            Some(2) => 0,
            Some(3) => PIE_BASE,
            _ => return Err("not an executable"),
        };
        let count = u16_at(file, 56).ok_or(SHORT)?;
        if u16_at(file, 54) != Some(HEADER as u16) || count > MAX_HEADERS {
            return Err("its program headers are not valid");
        }
        let headers = u64_at(file, 32).ok_or(SHORT)?;
        let entry = u64_at(file, 24).ok_or(SHORT)?.wrapping_add(bias);
        if headers
            .checked_add(u64::from(count) * HEADER as u64)
            .is_none_or(|e| e > file.len() as u64)
        {
            return Err(SHORT);
        }
        let image = Image { file, bias, entry, headers: headers as usize, count };
        for i in 0..count {
            if image.header(i) == Some(PT_INTERP) {
                return Err("it needs a dynamic linker, which gala micro does not have");
            }
        }
        for l in image.loads() {
            let fits = |a: u64, b: u64, top: u64| a.checked_add(b).is_some_and(|e| e <= top);
            if l.start < bias // it wrapped
                || !fits(l.start, l.size, TOP)
                || !fits(l.offset, l.in_file, file.len() as u64)
                || l.in_file > l.size
                || !l.start.wrapping_sub(l.offset).is_multiple_of(0x1000)
            {
                return Err("a segment lies outside the file or the address space");
            }
        }
        if image.loads().next().is_none() {
            return Err("it has nothing to load");
        }
        Ok(image)
    }

    fn header(&self, i: u16) -> Option<u32> {
        u32_at(self.file, self.headers + HEADER * usize::from(i))
    }

    pub fn loads(&self) -> impl Iterator<Item = Load> + '_ {
        (0..self.count).filter(|&i| self.header(i) == Some(PT_LOAD)).filter_map(|i| {
            let at = self.headers + HEADER * usize::from(i);
            Some(Load {
                flags: u32_at(self.file, at + 4)?,
                offset: u64_at(self.file, at + 8)?,
                start: u64_at(self.file, at + 16)?.wrapping_add(self.bias),
                in_file: u64_at(self.file, at + 32)?,
                size: u64_at(self.file, at + 40)?,
            })
        })
    }

    /// Where the program finds its program headers (AT_PHDR); 0: nowhere.
    pub fn headers(&self) -> u64 {
        let at = self.headers as u64;
        let holds = |l: &Load| at >= l.offset && at - l.offset < l.in_file;
        self.loads().find(holds).map_or(0, |l| l.start + (at - l.offset))
    }

    /// The first page above every segment: where the heap starts.
    pub fn end(&self) -> u32 {
        self.loads().map(|l| l.pages().1).max().unwrap_or(0)
    }

    /// The file's bytes for a page: fewer than a page where the rest reads
    /// as zero. Of segments that share a page the last one has it, as if
    /// each were mapped over the one before.
    pub fn page(&self, page: u32) -> &'a [u8] {
        let covers = |l: &Load| (l.pages().0..l.pages().1).contains(&page);
        let Some(l) = self.loads().filter(covers).last() else { return &[] };
        let start = (l.offset & !0xfff) + (u64::from(page - l.pages().0) << 12);
        let end = (l.offset + l.in_file).min(start + 0x1000);
        self.file.get(start as usize..end as usize).unwrap_or(&[])
    }
}
