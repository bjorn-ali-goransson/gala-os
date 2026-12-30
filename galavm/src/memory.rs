//! The guest's RAM: one host allocation, seen by the guest as up to two
//! ranges, below the PCI hole (`LOW_END`, 3 GiB) and from 4 GiB on, as a
//! PC's firmware lays it out (the local APIC, the HPET and device memory
//! live in the hole).
//!
//! The guest's processors write it while galavm's threads look at it, so
//! once the machine runs nothing borrows it: what is wanted is copied out
//! or in. Only the loader, before that, has it to itself (`slice_mut`).

use std::sync::atomic::{AtomicU64, Ordering};

/// Where low RAM ends: the hole for devices is [3 GiB, 4 GiB).
pub const LOW_END: u64 = 3 << 30;
/// Where RAM above the hole starts.
pub const HIGH_START: u64 = 4 << 30;

pub struct Ram {
    /// The allocation, for as long as the RAM is there.
    _bytes: Box<dyn AsMut<[u8]> + Send>,
    /// Its `size` bytes.
    host: *mut u8,
    size: u64,
}

// SAFETY: `host` is the allocation's own memory, which any thread may
// reach: it is only copied from and to, or borrowed through a `&mut Ram`,
// which one thread has.
unsafe impl Send for Ram {}
// SAFETY: as above.
unsafe impl Sync for Ram {}

impl Ram {
    /// RAM of `size` bytes over `bytes` (that long, zeroed).
    pub fn new(mut bytes: Box<dyn AsMut<[u8]> + Send>, size: u64) -> Ram {
        let all = bytes.as_mut().as_mut();
        assert!(all.len() as u64 >= size, "an allocation smaller than the RAM");
        let host = all.as_mut_ptr();
        Ram { _bytes: bytes, host, size }
    }

    /// Zeroed RAM on the host's heap (tests; the backends map their own).
    pub fn zeroed(size: u64) -> Ram {
        Ram::new(Box::new(vec![0u8; size as usize]), size)
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// The guest-physical ranges, low first: (guest base, host offset, length).
    pub fn ranges(&self) -> Vec<(u64, u64, u64)> {
        self.both().into_iter().filter(|r| r.2 != 0).collect()
    }

    /// As `ranges`, the high one empty when there is none.
    fn both(&self) -> [(u64, u64, u64); 2] {
        let low = self.size.min(LOW_END);
        [(0, 0, low), (HIGH_START, LOW_END, self.size - low)]
    }

    /// The highest guest-physical address of RAM, exclusive.
    pub fn top(&self) -> u64 {
        self.ranges().last().map_or(0, |&(b, _, l)| b + l)
    }

    /// Where the host has guest range [gpa, gpa + len), if it is RAM.
    fn at(&self, gpa: u64, len: u64) -> Option<*mut u8> {
        let (base, off, _) = self
            .both()
            .into_iter()
            .find(|&(b, _, l)| gpa >= b && gpa.checked_add(len).is_some_and(|e| e <= b + l))?;
        // SAFETY: inside the allocation, whose ranges `both` gives.
        Some(unsafe { self.host.add((off + gpa - base) as usize) })
    }

    /// The bytes of guest range [gpa, gpa + len) themselves, if it is RAM:
    /// for the loader, while no guest runs.
    pub fn slice_mut(&mut self, gpa: u64, len: u64) -> Option<&mut [u8]> {
        let at = self.at(gpa, len)?;
        // SAFETY: `len` bytes of the allocation, borrowed as `self` is.
        Some(unsafe { std::slice::from_raw_parts_mut(at, len as usize) })
    }

    pub fn write(&self, gpa: u64, data: &[u8]) -> Result<(), String> {
        let at = self
            .at(gpa, data.len() as u64)
            .ok_or_else(|| format!("{gpa:#x}+{:#x}: not RAM", data.len()))?;
        // SAFETY: that many bytes of the allocation, which nothing of
        // galavm's borrows while `self` is shared.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), at, data.len()) };
        Ok(())
    }

    /// Fills `out` with the bytes from `gpa` on, if they are RAM.
    pub fn read_into(&self, gpa: u64, out: &mut [u8]) -> Option<()> {
        let at = self.at(gpa, out.len() as u64)?;
        // SAFETY: as in `write`.
        unsafe { std::ptr::copy_nonoverlapping(at, out.as_mut_ptr(), out.len()) };
        Some(())
    }

    pub fn read(&self, gpa: u64, len: u64) -> Option<Vec<u8>> {
        let mut out = vec![0; len as usize];
        self.read_into(gpa, &mut out)?;
        Some(out)
    }

    pub fn write_u64(&self, gpa: u64, v: u64) -> Result<(), String> {
        self.write(gpa, &v.to_le_bytes())
    }

    /// The word at `gpa`: one of the guest's that it may be writing (a page
    /// table's entry, a signal) is seen before or after, never halfway,
    /// with all that the guest wrote before it.
    pub fn read_u64(&self, gpa: u64) -> Option<u64> {
        let at = self.at(gpa, 8)?.cast::<u64>();
        if at.is_aligned() {
            // SAFETY: an aligned word of the allocation, which nothing of
            // galavm's borrows while `self` is shared.
            return Some(unsafe { AtomicU64::from_ptr(at) }.load(Ordering::Acquire));
        }
        let mut bytes = [0; 8];
        self.read_into(gpa, &mut bytes)?;
        Some(u64::from_le_bytes(bytes))
    }

    /// The whole allocation (for mapping it into the hypervisor).
    pub fn host(&self) -> *mut u8 {
        self.host
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_and_high_ram_and_the_hole() {
        // Reserved, not touched: the host gives pages as they are.
        let ram = Ram::zeroed(LOW_END + (16 << 20));
        assert_eq!(ram.ranges(), [(0, 0, LOW_END), (HIGH_START, LOW_END, 16 << 20)]);
        assert_eq!(ram.top(), HIGH_START + (16 << 20));
        for gpa in [0x1000, LOW_END - 8, HIGH_START, HIGH_START + (16 << 20) - 8] {
            ram.write_u64(gpa, gpa ^ 0x55).unwrap();
            assert_eq!(ram.read_u64(gpa), Some(gpa ^ 0x55));
        }
        ram.write(0x2001, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert_eq!(ram.read_u64(0x2001), Some(0x0807_0605_0403_0201));
        // The hole, across an end, and past where addresses end.
        for (gpa, len) in [(LOW_END, 1), (LOW_END - 4, 8), (ram.top(), 1), (u64::MAX - 1, 8)] {
            assert_eq!(ram.read(gpa, len), None, "{gpa:#x}+{len}");
            assert!(ram.write(gpa, &vec![0; len as usize]).unwrap_err().contains("not RAM"));
        }
    }
}
