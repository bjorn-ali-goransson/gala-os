//! The program's file: a PE32+ executable for x64 (Microsoft's "PE
//! Format"). It is read in place and never trusted: every field goes
//! through `get`.

use core::cmp::Ordering;

#[derive(Clone, Copy)]
pub struct Image<'a> {
    file: &'a [u8],
    pub base: u64,
    pub size: u32,
    pub entry: u32,
    pub stack_reserve: u64,
    headers: u32,
    sections: usize,
    count: u16,
}

#[derive(Clone, Copy)]
pub struct Section {
    pub rva: u32,
    pub size: u32,
    raw: u32,
    raw_size: u32,
    pub flags: u32,
}

pub fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}
pub fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
pub fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

impl<'a> Image<'a> {
    /// The program, or why it cannot run here.
    pub fn parse(file: &'a [u8]) -> Result<Self, &'static str> {
        const SHORT: &str = "the file is cut short";
        if file.get(..2) != Some(b"MZ") {
            return Err("not an executable");
        }
        let pe = u32_at(file, 0x3c).ok_or(SHORT)? as usize;
        let h = file.get(pe..).ok_or(SHORT)?;
        if h.get(..4) != Some(b"PE\0\0") {
            return Err("not a PE file");
        }
        if u16_at(h, 4) != Some(0x8664) || u16_at(h, 24) != Some(0x20b) {
            return Err("not an x64 program");
        }
        let optional = usize::from(u16_at(h, 20).ok_or(SHORT)?);
        let image = Image {
            file,
            base: u64_at(h, 24 + 24).ok_or(SHORT)?,
            size: u32_at(h, 24 + 56).ok_or(SHORT)?,
            entry: u32_at(h, 24 + 16).ok_or(SHORT)?,
            stack_reserve: u64_at(h, 24 + 72).ok_or(SHORT)?,
            headers: u32_at(h, 24 + 60).ok_or(SHORT)?,
            sections: pe + 24 + optional,
            count: u16_at(h, 6).ok_or(SHORT)?,
        };
        if u32_at(h, 24 + 32) != Some(0x1000) {
            return Err("its sections are not page aligned");
        }
        if !image.base.is_multiple_of(0x10000) || image.base == 0 || image.size == 0 {
            return Err("its image base or size is not valid");
        }
        // Data directory 1: imports. No DLLs here.
        if u32_at(h, 24 + 108).ok_or(SHORT)? > 1 && u32_at(h, 24 + 112 + 8).ok_or(SHORT)? != 0 {
            return Err("it imports DLLs, which gala micro does not have");
        }
        for i in 0..image.count {
            let s = image.section(i).ok_or(SHORT)?;
            if s.rva % 0x1000 != 0
                || s.rva.checked_add(s.size).is_none_or(|end| end > image.size)
                || s.raw.checked_add(s.raw_size).is_none_or(|end| end as usize > file.len())
            {
                return Err("a section lies outside the image or the file");
            }
        }
        Ok(image)
    }

    pub fn sections(&self) -> impl Iterator<Item = Section> + '_ {
        (0..self.count).filter_map(|i| self.section(i))
    }

    fn section(&self, i: u16) -> Option<Section> {
        let at = self.sections + 40 * usize::from(i);
        let virtual_size = u32_at(self.file, at + 8)?;
        let raw_size = u32_at(self.file, at + 16)?;
        Some(Section {
            rva: u32_at(self.file, at + 12)?,
            size: if virtual_size == 0 { raw_size } else { virtual_size },
            raw: u32_at(self.file, at + 20)?,
            raw_size,
            flags: u32_at(self.file, at + 36)?,
        })
    }

    /// The file's bytes for the page at `rva`: fewer than a page where the
    /// rest reads as zero.
    pub fn page(&self, rva: u32) -> &'a [u8] {
        let (start, len) = if rva < self.headers {
            (rva, self.headers - rva)
        } else {
            let Some(s) = self.sections().find(|s| rva >= s.rva && rva - s.rva < s.size) else {
                return &[];
            };
            let at = rva - s.rva;
            (s.raw.saturating_add(at), s.raw_size.min(s.size).saturating_sub(at))
        };
        let start = start as usize;
        let end = (start + len.min(0x1000) as usize).min(self.file.len());
        self.file.get(start..end).unwrap_or(&[])
    }

    /// The export `name`'s address in the image. Names are sorted, as the
    /// format has it; a table that lies finds nothing.
    pub fn export(&self, name: &[u8]) -> Option<u32> {
        let pe = u32_at(self.file, 0x3c)? as usize;
        let table = u32_at(self.file, pe + 24 + 112)?;
        let field = |at: u32| self.at(table.checked_add(at)?).map(u32::from_le_bytes);
        let (functions, names, ordinals) = (field(28)?, field(32)?, field(36)?);
        let (mut low, mut high) = (0, field(24)?);
        while low < high {
            let middle = low + (high - low) / 2;
            let text = self.at(names.checked_add(middle.checked_mul(4)?)?)?;
            let text = u32::from_le_bytes(text);
            let byte = |n: u32| self.at::<1>(text.checked_add(n)?).map(|[b]| b);
            // With the NUL that ends it.
            let wanted = name.iter().copied().chain([0]);
            let mut order = Ordering::Equal;
            for (n, want) in (0..).zip(wanted) {
                order = byte(n)?.cmp(&want);
                if order.is_ne() {
                    break;
                }
            }
            match order {
                Ordering::Less => low = middle + 1,
                Ordering::Greater => high = middle,
                Ordering::Equal => {
                    let n = self.at(ordinals.checked_add(middle.checked_mul(2)?)?)?;
                    let n = u32::from(u16::from_le_bytes(n));
                    return self.at(functions.checked_add(4 * n)?).map(u32::from_le_bytes);
                }
            }
        }
        None
    }

    /// `N` bytes of the file's at `rva`, on one page.
    fn at<const N: usize>(&self, rva: u32) -> Option<[u8; N]> {
        let offset = rva as usize % 0x1000;
        self.page(rva & !0xfff).get(offset..offset + N)?.try_into().ok()
    }
}
