//! One open's GPU virtual address space: which ranges map which buffer
//! object, kept by amdgpu's rules for GEM_VA (Linux 6.18's
//! amdgpu_gem_va_ioctl, amdgpu_vm_verify_parameters, amdgpu_vm_bo_map,
//! amdgpu_vm_bo_unmap, amdgpu_vm_bo_clear_mappings and
//! amdgpu_vm_bo_replace_map in amdgpu_gem.c and amdgpu_vm.c, MIT;
//! THIRD_PARTY.md). The rules are amdgpu's; the code is gala's, a sorted
//! list rather than an interval tree.
//!
//! The sim backend keeps only this bookkeeping; the real backend writes
//! the page tables (`amd::gmc`) from it. Either way the bookkeeping is
//! what a command submission's buffers are checked against.

use super::uapi::*;
use crate::lx::errno::{EINVAL, ENOENT, ENOMEM};
use crate::mm::heap::TryVec;
use alloc::vec::Vec;

/// The GPU's page.
pub const GPU_PAGE: u64 = 4096;
/// amdgpu's AMDGPU_VA_RESERVED_BOTTOM: the lowest 64 KiB are never mapped.
pub const RESERVED_BOTTOM: u64 = 1 << 16;
/// AMDGPU_VA_RESERVED_TOP: the trap handler (8 KiB), the SEQ64 area
/// (2 MiB) and the CSA (2 MiB) at the top of the space.
pub const RESERVED_TOP: u64 = (8 << 10) + (2 << 20) + (2 << 20);
/// The hole of a 48-bit space whose upper half is sign-extended
/// (AMDGPU_GMC_HOLE_START/END/MASK).
pub const HOLE_START: u64 = 0x0000_8000_0000_0000;
pub const HOLE_END: u64 = 0xffff_8000_0000_0000;
pub const HOLE_MASK: u64 = 0x0000_ffff_ffff_ffff;

/// One mapping: `[start, end)` in bytes, of `bo` (None for a partially
/// resident range, AMDGPU_VM_PAGE_PRT) from `offset` in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub start: u64,
    pub end: u64,
    pub bo: Option<u64>,
    pub offset: u64,
    pub flags: u32,
}

/// The address space. `pages` is the GPU's page count
/// (`vm_manager.max_pfn`: 1 << 36 for gfx12's 48 bits).
pub struct Vm {
    pages: u64,
    mappings: Vec<Mapping>,
}

/// What GEM_VA asks, after its object was looked up: the object's id and
/// size (None for CLEAR and for PRT).
#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub op: u32,
    pub flags: u32,
    pub va: u64,
    pub offset: u64,
    pub size: u64,
    pub bo: Option<(u64, u64)>,
}

impl Vm {
    pub const fn new(pages: u64) -> Vm {
        Vm { pages, mappings: Vec::new() }
    }

    /// The highest address + 1 a mapping may reach.
    pub fn limit(&self) -> u64 {
        (self.pages * GPU_PAGE).saturating_sub(RESERVED_TOP)
    }

    pub fn mappings(&self) -> &[Mapping] {
        &self.mappings
    }

    /// Bytes mapped.
    pub fn mapped(&self) -> u64 {
        self.mappings.iter().map(|m| m.end - m.start).sum()
    }

    /// The checks GEM_VA makes before it looks its object up, in
    /// amdgpu's order: the address (reserved bottom, the hole, the
    /// reserved top), the flags, the operation. Ok with the address its
    /// hole bits cleared.
    pub fn check(&self, va: &GemVa) -> Result<u64, u16> {
        if va.va < RESERVED_BOTTOM {
            return Err(EINVAL);
        }
        if (HOLE_START..HOLE_END).contains(&va.va) {
            return Err(EINVAL);
        }
        let addr = va.va & HOLE_MASK;
        if addr.wrapping_add(va.size) > self.limit() || addr.checked_add(va.size).is_none() {
            return Err(EINVAL);
        }
        if va.flags & !AMDGPU_VA_VALID_FLAGS != 0 && va.flags & !AMDGPU_VA_PRT_FLAGS != 0 {
            return Err(EINVAL);
        }
        match va.operation {
            AMDGPU_VA_OP_MAP | AMDGPU_VA_OP_UNMAP | AMDGPU_VA_OP_CLEAR | AMDGPU_VA_OP_REPLACE => {}
            _ => return Err(EINVAL),
        }
        Ok(addr)
    }

    /// amdgpu_vm_verify_parameters.
    fn verify(&self, saddr: u64, offset: u64, size: u64, bo_size: Option<u64>) -> Result<(), u16> {
        let mask = GPU_PAGE - 1;
        if saddr & mask != 0 || offset & mask != 0 || size & mask != 0 {
            return Err(EINVAL);
        }
        if saddr.checked_add(size).is_none() || offset.checked_add(size).is_none() || size == 0 {
            return Err(EINVAL);
        }
        if bo_size.is_some_and(|s| offset + size > s) {
            return Err(EINVAL);
        }
        if (saddr + size - 1) / GPU_PAGE >= self.pages {
            return Err(EINVAL);
        }
        Ok(())
    }

    /// Carries out a checked request (`check` first, the object looked
    /// up): MAP, UNMAP, CLEAR or REPLACE.
    pub fn apply(&mut self, r: &Request) -> Result<(), u16> {
        let bo = r.bo.map(|(id, _)| id);
        match r.op {
            AMDGPU_VA_OP_MAP => {
                self.verify(r.va, r.offset, r.size, r.bo.map(|(_, s)| s))?;
                if self.overlapping(r.va, r.va + r.size).next().is_some() {
                    return Err(EINVAL);
                }
                self.insert(Mapping {
                    start: r.va,
                    end: r.va + r.size,
                    bo,
                    offset: r.offset,
                    flags: r.flags,
                })
            }
            AMDGPU_VA_OP_UNMAP => {
                // The object's mapping that starts there; its size is not
                // asked.
                let i = self
                    .mappings
                    .iter()
                    .position(|m| m.start == r.va && m.bo == bo)
                    .ok_or(ENOENT)?;
                self.mappings.remove(i);
                Ok(())
            }
            AMDGPU_VA_OP_CLEAR => {
                self.verify(r.va, 0, r.size, None)?;
                self.clear(r.va, r.va + r.size)
            }
            AMDGPU_VA_OP_REPLACE => {
                self.verify(r.va, r.offset, r.size, r.bo.map(|(_, s)| s))?;
                self.clear(r.va, r.va + r.size)?;
                self.insert(Mapping {
                    start: r.va,
                    end: r.va + r.size,
                    bo,
                    offset: r.offset,
                    flags: r.flags,
                })
            }
            _ => Err(EINVAL),
        }
    }

    fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = usize> + '_ {
        self.mappings
            .iter()
            .enumerate()
            .filter(move |(_, m)| m.start < end && start < m.end)
            .map(|(i, _)| i)
    }

    fn insert(&mut self, m: Mapping) -> Result<(), u16> {
        let at = self.mappings.partition_point(|x| x.start < m.start);
        self.mappings.try_insert(at, m).map_err(|_| ENOMEM)
    }

    /// Removes `[start, end)` from every mapping in it: one that only
    /// partly overlaps keeps its part outside (amdgpu's "before" and
    /// "after" pieces, the after piece's offset moved on).
    fn clear(&mut self, start: u64, end: u64) -> Result<(), u16> {
        // Room for the at most one extra piece a split makes, first.
        self.mappings.try_reserve(1).map_err(|_| ENOMEM)?;
        let mut i = 0;
        while i < self.mappings.len() {
            let m = self.mappings[i];
            if m.end <= start || end <= m.start {
                i += 1;
                continue;
            }
            let before = (m.start < start).then_some(Mapping { end: start, ..m });
            let after = (m.end > end).then_some(Mapping {
                start: end,
                offset: m.offset + (end - m.start),
                ..m
            });
            match (before, after) {
                (Some(b), Some(a)) => {
                    self.mappings[i] = b;
                    // Reserved above: the only split that adds one.
                    let _ = self.mappings.try_insert(i + 1, a);
                    i += 2;
                }
                (Some(piece), None) | (None, Some(piece)) => {
                    self.mappings[i] = piece;
                    i += 1;
                }
                (None, None) => {
                    self.mappings.remove(i);
                }
            }
        }
        Ok(())
    }

    /// Drops every mapping of object `bo` (its handle closed:
    /// amdgpu_gem_object_close's amdgpu_vm_bo_del).
    pub fn remove_bo(&mut self, bo: u64) {
        self.mappings.retain(|m| m.bo != Some(bo));
    }

    /// Whether `[start, start + len)` is mapped throughout, by objects
    /// (not PRT ranges) and without gaps: what a command submission's
    /// indirect buffers must be.
    pub fn covers(&self, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else { return false };
        let mut at = start & HOLE_MASK;
        let end = at + (end - start);
        if len == 0 {
            return false;
        }
        while at < end {
            match self.mappings.iter().find(|m| m.start <= at && at < m.end && m.bo.is_some()) {
                Some(m) => at = m.end,
                None => return false,
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGES: u64 = 1 << 36;

    fn req(op: u32, va: u64, size: u64, bo: Option<(u64, u64)>) -> Request {
        Request { op, flags: AMDGPU_VM_PAGE_READABLE, va, offset: 0, size, bo }
    }

    fn gem_va(op: u32, va: u64, size: u64, flags: u32) -> GemVa {
        GemVa {
            handle: 1,
            operation: op,
            flags,
            va,
            offset: 0,
            size,
            timeline_point: 0,
            timeline_syncobj: 0,
            num_syncobjs: 0,
            syncobjs: 0,
        }
    }

    #[test]
    fn addresses_are_checked_as_amdgpu_checks_them() {
        let vm = Vm::new(PAGES);
        let r = AMDGPU_VM_PAGE_READABLE;
        assert_eq!(vm.limit(), 0xffff_ffbf_e000);
        assert_eq!(vm.check(&gem_va(AMDGPU_VA_OP_MAP, 0x1000, 0x1000, r)), Err(EINVAL));
        assert_eq!(vm.check(&gem_va(AMDGPU_VA_OP_MAP, 0x10000, 0x1000, r)), Ok(0x10000));
        assert_eq!(vm.check(&gem_va(AMDGPU_VA_OP_MAP, HOLE_START, 0x1000, r)), Err(EINVAL));
        // The upper half is the low addresses' sign extension.
        assert_eq!(
            vm.check(&gem_va(AMDGPU_VA_OP_MAP, 0xffff_8000_0000_0000, 0x1000, r)),
            Ok(0x8000_0000_0000)
        );
        // The top reserved area (an upper-half address, given
        // sign-extended: the same address unextended is in the hole).
        assert_eq!(
            vm.check(&gem_va(AMDGPU_VA_OP_MAP, 0xffff_ffff_ffbf_d000, 0x2000, r)),
            Err(EINVAL)
        );
        assert_eq!(
            vm.check(&gem_va(AMDGPU_VA_OP_MAP, 0xffff_ffff_ffbf_d000, 0x1000, r)),
            Ok(0xffff_ffbf_d000)
        );
        assert_eq!(vm.check(&gem_va(AMDGPU_VA_OP_MAP, 0xffff_ffbf_d000, 0x1000, r)), Err(EINVAL));
        // A PRT flag goes with DELAY_UPDATE only; others with the valid set.
        assert!(vm.check(&gem_va(AMDGPU_VA_OP_MAP, 0x10000, 0x1000, AMDGPU_VM_PAGE_PRT)).is_ok());
        assert_eq!(
            vm.check(&gem_va(AMDGPU_VA_OP_MAP, 0x10000, 0x1000, AMDGPU_VM_PAGE_PRT | r)),
            Err(EINVAL)
        );
        assert_eq!(vm.check(&gem_va(AMDGPU_VA_OP_MAP, 0x10000, 0x1000, 1 << 20)), Err(EINVAL));
        assert_eq!(vm.check(&gem_va(9, 0x10000, 0x1000, r)), Err(EINVAL));
    }

    #[test]
    fn maps_overlaps_unmaps_and_clears() {
        let mut vm = Vm::new(PAGES);
        let bo = Some((7, 0x4000));
        assert_eq!(vm.apply(&req(AMDGPU_VA_OP_MAP, 0x100000, 0x4000, bo)), Ok(()));
        // Overlapping is EINVAL, whoever's object.
        assert_eq!(
            vm.apply(&req(AMDGPU_VA_OP_MAP, 0x103000, 0x1000, Some((8, 0x1000)))),
            Err(EINVAL)
        );
        // Not page aligned, empty, past the object.
        assert_eq!(vm.apply(&req(AMDGPU_VA_OP_MAP, 0x200800, 0x1000, bo)), Err(EINVAL));
        assert_eq!(vm.apply(&req(AMDGPU_VA_OP_MAP, 0x200000, 0, bo)), Err(EINVAL));
        assert_eq!(vm.apply(&req(AMDGPU_VA_OP_MAP, 0x200000, 0x5000, bo)), Err(EINVAL));
        assert!(vm.covers(0x100000, 0x4000));
        assert!(!vm.covers(0x100000, 0x4001));
        assert_eq!(vm.mapped(), 0x4000);
        // Unmap needs the mapping's start and its object.
        assert_eq!(vm.apply(&req(AMDGPU_VA_OP_UNMAP, 0x101000, 0, bo)), Err(ENOENT));
        assert_eq!(vm.apply(&req(AMDGPU_VA_OP_UNMAP, 0x100000, 0, Some((8, 0x1000)))), Err(ENOENT));
        assert_eq!(vm.apply(&req(AMDGPU_VA_OP_UNMAP, 0x100000, 0, bo)), Ok(()));
        assert_eq!(vm.mapped(), 0);
        // Clear splits what it partly covers.
        vm.apply(&req(AMDGPU_VA_OP_MAP, 0x100000, 0x4000, bo)).unwrap();
        vm.apply(&req(AMDGPU_VA_OP_CLEAR, 0x101000, 0x2000, None)).unwrap();
        let m = vm.mappings();
        assert_eq!(m.len(), 2);
        assert_eq!((m[0].start, m[0].end, m[0].offset), (0x100000, 0x101000, 0));
        assert_eq!((m[1].start, m[1].end, m[1].offset), (0x103000, 0x104000, 0x3000));
        assert!(!vm.covers(0x100000, 0x4000));
        // Replace clears its range and maps.
        vm.apply(&req(AMDGPU_VA_OP_REPLACE, 0x100000, 0x2000, Some((9, 0x2000)))).unwrap();
        assert_eq!(vm.mappings().len(), 2);
        assert_eq!(vm.mappings()[0].bo, Some(9));
        assert!(vm.covers(0x100000, 0x2000));
        vm.remove_bo(9);
        assert_eq!(vm.mappings().len(), 1);
    }
}
