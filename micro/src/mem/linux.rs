//! What Linux programs do with their address space: mappings a page at a
//! time, which join and split freely. Their segments are nobody's
//! allocation (`alloc` 0), so equal neighbours become one.

use super::*;
use crate::elf;

/// No room: the address space, or the table of segments, is full.
pub struct Full;

impl<'a> Space<'a> {
    pub fn load_elf(&mut self, image: elf::Image<'a>) -> Result<(), &'static str> {
        for l in image.loads() {
            let (start, end) = l.pages();
            if start < 0x10 {
                return Err("a segment lies outside the address space");
            }
            let protect = linux_protect(l.flags >> 2 & 1 | l.flags & 2 | (l.flags & 1) << 2);
            self.replace(start, end, protect, Kind::Elf).map_err(|_| "it has too many segments")?;
        }
        self.elf = Some(image);
        Ok(())
    }

    fn linux_room(&self) -> Result<(), Full> {
        // Two boundaries and a new segment.
        if self.count + 3 <= MAX_SEGS { Ok(()) } else { Err(Full) }
    }

    /// Maps [start, end) in place of what was there.
    fn replace(&mut self, start: u32, end: u32, protect: u16, kind: Kind) -> Result<(), Full> {
        self.unmap(start, end)?;
        if start < end {
            self.map(start, end - start, 0, protect, protect, kind);
            self.changed();
        }
        Ok(())
    }

    /// Zeros at [start, end), in place of what was there (MAP_FIXED).
    pub fn map_zeros(&mut self, start: u32, end: u32, protect: u16) -> Result<(), Full> {
        self.replace(start, end, protect, Kind::Private)
    }

    /// Nothing is mapped in [start, end).
    pub fn is_unmapped(&self, start: u32, end: u32) -> bool {
        self.is_free(start, end)
    }

    /// The highest free range of `pages` below `top`.
    pub fn free_below(&self, top: u32, pages: u32) -> Option<u32> {
        let mut top = top;
        for s in self.segs().iter().rev() {
            if s.start < top {
                if top.saturating_sub(s.end()) >= pages {
                    break;
                }
                top = s.start;
            }
        }
        top.checked_sub(pages).filter(|&s| s >= 0x10)
    }

    pub fn unmap(&mut self, start: u32, end: u32) -> Result<(), Full> {
        self.linux_room()?;
        self.code_changes(start, end);
        self.split(start);
        self.split(end);
        while let Some(i) = self.segs().iter().position(|s| s.start >= start && s.end() <= end) {
            self.remove(i);
        }
        self.drop_frames(start, end);
        self.changed();
        Ok(())
    }

    /// Every page of [start, end) is mapped.
    pub fn is_mapped(&self, start: u32, end: u32) -> bool {
        self.in_one_allocation(start, end).is_some()
    }

    pub fn reprotect(&mut self, start: u32, end: u32, protect: u16) -> Result<(), Full> {
        self.linux_room()?;
        self.set(start, end, protect);
        Ok(())
    }

    /// Forgets the pages' contents: they read as at first again
    /// (MADV_DONTNEED).
    pub fn forget(&mut self, start: u32, end: u32) {
        self.code_changes(start, end);
        self.drop_frames(start, end);
        self.changed();
    }

    /// Pages of RAM in use now.
    pub fn in_use(&self) -> usize {
        self.used
    }
}

/// PROT_READ 1, PROT_WRITE 2, PROT_EXEC 4, as a page's protection here
/// (on x86-64 what can be written or executed can be read).
pub fn linux_protect(prot: u32) -> u16 {
    match (prot & 4 != 0, prot & 2 != 0) {
        (true, true) => 0x40,
        (true, false) => EXECUTE_READ,
        (false, true) => READWRITE,
        (false, false) if prot & 1 != 0 => READONLY,
        _ => NOACCESS,
    }
}
