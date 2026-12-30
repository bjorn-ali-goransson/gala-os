//! The guest's RAM: one host allocation, seen by the guest as up to two
//! ranges, below the PCI hole (`LOW_END`, 3 GiB) and from 4 GiB on, as a
//! PC's firmware lays it out (the local APIC, the HPET and device memory
//! live in the hole).

/// Where low RAM ends: the hole for devices is [3 GiB, 4 GiB).
pub const LOW_END: u64 = 3 << 30;
/// Where RAM above the hole starts.
pub const HIGH_START: u64 = 4 << 30;

pub struct Ram {
    bytes: Box<dyn AsMut<[u8]> + Send>,
    size: u64,
}

/// A guest-physical range of RAM: (base, length).
pub type Range = (u64, u64);

impl Ram {
    /// RAM of `size` bytes over `bytes` (exactly `size` long, zeroed).
    pub fn new(bytes: Box<dyn AsMut<[u8]> + Send>, size: u64) -> Ram {
        Ram { bytes, size }
    }

    /// Zeroed RAM on the host's heap (tests; the KVM backend maps its own).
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

    /// The host bytes behind guest range [gpa, gpa + len), if it is RAM.
    pub fn slice_mut(&mut self, gpa: u64, len: u64) -> Option<&mut [u8]> {
        let (base, off, _) = self
            .both()
            .into_iter()
            .find(|&(b, _, l)| gpa >= b && gpa.checked_add(len).is_some_and(|e| e <= b + l))?;
        let start = (off + gpa - base) as usize;
        self.bytes.as_mut().as_mut().get_mut(start..start + len as usize)
    }

    pub fn write(&mut self, gpa: u64, data: &[u8]) -> Result<(), String> {
        self.slice_mut(gpa, data.len() as u64)
            .ok_or_else(|| format!("{gpa:#x}+{:#x}: not RAM", data.len()))?
            .copy_from_slice(data);
        Ok(())
    }

    pub fn write_u64(&mut self, gpa: u64, v: u64) -> Result<(), String> {
        self.write(gpa, &v.to_le_bytes())
    }

    pub fn read(&mut self, gpa: u64, len: u64) -> Option<Vec<u8>> {
        self.slice_mut(gpa, len).map(|s| s.to_vec())
    }

    pub fn read_u64(&mut self, gpa: u64) -> Option<u64> {
        Some(u64::from_le_bytes(self.slice_mut(gpa, 8)?.try_into().ok()?))
    }

    /// The whole allocation (for mapping it into the hypervisor).
    pub fn host(&mut self) -> &mut [u8] {
        self.bytes.as_mut().as_mut()
    }
}
