//! GMC v12's page table entries: what a GPU mapping (GEM_VA) becomes in
//! an RDNA4 card's page tables. A PTE is the page's address (bits 47:12)
//! and flags: VALID, SYSTEM (system memory, through the PCIe bus),
//! SNOOPED (cache-coherent with the CPU), the access bits, a fragment
//! size, gfx12's two-bit memory type at bits 55:54, NOALLOC, DCC, PRT
//! (a partially resident texture's unmapped page) and IS_PTE.
//!
//! Ported from amdgpu's `amdgpu_vm.h` (the bits), amdgpu_ttm.c's
//! `amdgpu_ttm_tt_pde_flags`/`_pte_flags` (the placement's bits),
//! amdgpu_vm.c's `amdgpu_vm_bo_update` (the mapping's access) and
//! gmc_v12_0.c's `gmc_v12_0_get_vm_pte` (the gfx12 bits); memory types
//! from `soc24_enum.h` (Linux 6.18, AMD's MIT notice: THIRD_PARTY.md).

pub const PTE_VALID: u64 = 1 << 0;
pub const PTE_SYSTEM: u64 = 1 << 1;
pub const PTE_SNOOPED: u64 = 1 << 2;
pub const PTE_TMZ: u64 = 1 << 3;
pub const PTE_EXECUTABLE: u64 = 1 << 4;
pub const PTE_READABLE: u64 = 1 << 5;
pub const PTE_WRITEABLE: u64 = 1 << 6;
pub const fn pte_frag(x: u64) -> u64 {
    (x & 0x1f) << 7
}
pub const PTE_NOALLOC: u64 = 1 << 58;
/// gfx12's PRT bit (earlier chips: bit 51).
pub const PTE_PRT_GFX12: u64 = 1 << 56;
pub const PTE_DCC: u64 = 1 << 58;
pub const PTE_IS_PTE: u64 = 1 << 63;
pub const fn pte_mtype_gfx12(flags: u64, mtype: u64) -> u64 {
    (flags & !(3 << 54)) | (mtype << 54)
}
/// soc24's MTYPE: noncoherent cached, uncached.
pub const MTYPE_NC: u64 = 0;
pub const MTYPE_UC: u64 = 3;

/// The page address bits a PTE holds.
pub const ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;

// GEM_VA's flags (amdgpu_drm.h).
pub const VM_PAGE_READABLE: u32 = 1 << 1;
pub const VM_PAGE_WRITEABLE: u32 = 1 << 2;
pub const VM_PAGE_EXECUTABLE: u32 = 1 << 3;
pub const VM_PAGE_PRT: u32 = 1 << 4;
pub const VM_MTYPE_MASK: u32 = 0xf << 5;
pub const VM_MTYPE_DEFAULT: u32 = 0;
pub const VM_MTYPE_NC: u32 = 1 << 5;
pub const VM_MTYPE_UC: u32 = 4 << 5;
pub const VM_PAGE_NOALLOC: u32 = 1 << 9;

// The buffer object's creation flags that change its PTEs.
pub const GEM_CREATE_UNCACHED: u64 = 1 << 14;
pub const GEM_CREATE_GFX12_DCC: u64 = 1 << 16;

/// Where a buffer object's pages are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// The card's memory; `cached` is TTM's bus caching (VRAM is
    /// uncached for the CPU, so not snooped).
    Vram,
    /// System memory the GPU reaches through the bus (GTT): `cached`
    /// pages are snooped.
    Gtt { cached: bool },
}

/// The PTE of one page of a mapping: `addr` is the page's address (in
/// the card's memory for VRAM, a bus address for GTT), `vm_flags` the
/// GEM_VA flags, `bo_flags` the buffer object's, `read_only` that its
/// pages are read-only (a user pointer's).
///
/// Bits as amdgpu_vm_bo_update builds them: the placement's
/// (amdgpu_ttm_tt_pte_flags), READABLE and WRITEABLE kept only where
/// the mapping asks for them, then gmc_v12_0_get_vm_pte's.
pub fn pte(
    addr: u64,
    placement: Placement,
    vm_flags: u32,
    bo_flags: u64,
    read_only: bool,
) -> Option<u64> {
    if addr & !ADDRESS_MASK != 0 {
        return None;
    }
    // amdgpu_ttm_tt_pde_flags and _pte_flags.
    let mut flags = PTE_VALID | PTE_READABLE;
    if let Placement::Gtt { cached } = placement {
        flags |= PTE_SYSTEM;
        if cached {
            flags |= PTE_SNOOPED;
        }
    }
    if !read_only {
        flags |= PTE_WRITEABLE;
    }
    // amdgpu_vm_bo_update: the mapping's own access.
    if vm_flags & VM_PAGE_READABLE == 0 {
        flags &= !PTE_READABLE;
    }
    if vm_flags & VM_PAGE_WRITEABLE == 0 {
        flags &= !PTE_WRITEABLE;
    }
    // gmc_v12_0_get_vm_pte.
    if vm_flags & VM_PAGE_EXECUTABLE != 0 {
        flags |= PTE_EXECUTABLE;
    } else {
        flags &= !PTE_EXECUTABLE;
    }
    flags = match vm_flags & VM_MTYPE_MASK {
        VM_MTYPE_UC => pte_mtype_gfx12(flags, MTYPE_UC),
        // DEFAULT, NC and everything else: NC.
        _ => pte_mtype_gfx12(flags, MTYPE_NC),
    };
    if vm_flags & VM_PAGE_NOALLOC != 0 {
        flags |= PTE_NOALLOC;
    } else {
        flags &= !PTE_NOALLOC;
    }
    if vm_flags & VM_PAGE_PRT != 0 {
        flags |= PTE_PRT_GFX12 | PTE_SNOOPED | PTE_SYSTEM | PTE_IS_PTE;
        flags &= !PTE_VALID;
    }
    if bo_flags & GEM_CREATE_GFX12_DCC != 0 {
        flags |= PTE_DCC;
    }
    if bo_flags & GEM_CREATE_UNCACHED != 0 {
        flags = pte_mtype_gfx12(flags, MTYPE_UC);
    }
    Some(addr | flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RW: u32 = VM_PAGE_READABLE | VM_PAGE_WRITEABLE;

    #[test]
    fn vram_and_system_pages() {
        // RADV's usual mapping: readable, writeable, executable, default
        // memory type.
        let v = pte(0x1_0000_0000, Placement::Vram, RW | VM_PAGE_EXECUTABLE, 0, false).unwrap();
        assert_eq!(v, 0x1_0000_0000 | PTE_VALID | PTE_READABLE | PTE_WRITEABLE | PTE_EXECUTABLE);
        let g = pte(0x8000_0000, Placement::Gtt { cached: true }, RW, 0, false).unwrap();
        assert_eq!(
            g,
            0x8000_0000 | PTE_VALID | PTE_SYSTEM | PTE_SNOOPED | PTE_READABLE | PTE_WRITEABLE
        );
        let wc =
            pte(0x8000_0000, Placement::Gtt { cached: false }, VM_PAGE_READABLE, 0, false).unwrap();
        assert_eq!(wc & (PTE_SNOOPED | PTE_WRITEABLE), 0);
        // A read-only page stays read-only whatever the mapping asks.
        let ro = pte(0x8000_0000, Placement::Gtt { cached: true }, RW, 0, true).unwrap();
        assert_eq!(ro & PTE_WRITEABLE, 0);
    }

    #[test]
    fn memory_types_and_gfx12_bits() {
        let uc = pte(0x1000, Placement::Vram, RW | VM_MTYPE_UC, 0, false).unwrap();
        assert_eq!((uc >> 54) & 3, MTYPE_UC);
        let nc = pte(0x1000, Placement::Vram, RW | VM_MTYPE_NC, 0, false).unwrap();
        assert_eq!((nc >> 54) & 3, MTYPE_NC);
        // A buffer created UNCACHED is UC whatever the mapping says.
        let forced =
            pte(0x1000, Placement::Vram, RW | VM_MTYPE_NC, GEM_CREATE_UNCACHED, false).unwrap();
        assert_eq!((forced >> 54) & 3, MTYPE_UC);
        let dcc = pte(0x1000, Placement::Vram, RW, GEM_CREATE_GFX12_DCC, false).unwrap();
        assert_ne!(dcc & PTE_DCC, 0);
        let na = pte(0x1000, Placement::Vram, RW | VM_PAGE_NOALLOC, 0, false).unwrap();
        assert_ne!(na & PTE_NOALLOC, 0);
    }

    #[test]
    fn a_prt_page_is_not_valid() {
        let p = pte(0, Placement::Vram, VM_PAGE_PRT, 0, false).unwrap();
        assert_eq!(p & PTE_VALID, 0);
        assert_eq!(
            p & (PTE_PRT_GFX12 | PTE_SNOOPED | PTE_SYSTEM | PTE_IS_PTE),
            PTE_PRT_GFX12 | PTE_SNOOPED | PTE_SYSTEM | PTE_IS_PTE
        );
    }

    #[test]
    fn the_address_is_a_page_below_256_tib() {
        assert_eq!(pte(0x1001, Placement::Vram, RW, 0, false), None);
        assert_eq!(pte(1 << 48, Placement::Vram, RW, 0, false), None);
        assert!(pte(ADDRESS_MASK, Placement::Vram, RW, 0, false).is_some());
    }
}
