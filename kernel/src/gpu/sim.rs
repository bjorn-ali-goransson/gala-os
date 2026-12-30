//! The `sim` backend: a Radeon RX 9070 XT (gfx1201, Navi 48) with no card
//! behind it. It answers DRM_AMDGPU_INFO from the gfx1201 entry of Mesa
//! 26.0.3's `src/amd/drm-shim/amdgpu_devices.c` (Copyright 2023 Google
//! LLC, MIT; THIRD_PARTY.md) and answers as Mesa's
//! `amdgpu_noop_drm_shim.c` does, so RADV on it sees what it sees on the
//! drm-shim on Linux (user/lx/radv_test is the comparison), with three
//! differences of substance, each a step toward the real backend's
//! answers rather than the shim's: an unknown query or firmware type is
//! EINVAL with a ledger row (the shim answers the ones it knows and
//! leaves the rest untouched), the memory heaps' usage is what this
//! device's buffer objects hold (the shim answers 0), and every answer is
//! cut at the caller's size (amdgpu's `min(size, sizeof)`; the shim
//! writes the whole struct).
//!
//! Buffer objects are system memory (a pagefile-backed section each);
//! submissions are checked, counted and their fences signalled at once,
//! nothing executed. What this backend cannot show is anything a GPU
//! computes: user/lx/radv_test's "dispatch: not executed" line.
//!
//! The real `amd` backend answers the same queries from the card: its IP
//! discovery table (`amd::discovery`), its firmware headers
//! (`amd::firmware`) and its registers; one known difference is that
//! gala's own driver brings up no graphics ring (compute only, ROADMAP
//! AMD), where this table, as the shim's, offers one.

use super::uapi::{self, Field, Heap, HwIp, dev_info as d};

pub const GFX: HwIp = HwIp {
    major: 12,
    minor: 0,
    capabilities: 0,
    ib_start_alignment: 32,
    ib_size_alignment: 32,
    available_rings: 0x1,
    ip_discovery_version: 0xc0001,
};

pub const COMPUTE: HwIp = HwIp { available_rings: 0xf, ..GFX };

/// (version, feature) of the CP's ME, PFP and MEC firmware.
pub const FW_ME: (u32, u32) = (2590, 29);
pub const FW_PFP: (u32, u32) = (2630, 29);
pub const FW_MEC: (u32, u32) = (2800, 29);

/// (dword offset, instance, value): GB_ADDR_CONFIG, the one register the
/// table knows.
pub const MMR_REGS: &[(u32, u32, u32)] = &[(0x263e, 0xffff_ffff, 0x0820_0545)];

pub const DEVICE_ID: u32 = 0x7550;
/// PCI identity as the drm-shim's sysfs files give it (its `device`
/// file says 0x15e7 whatever the GPU id; gala answers the table's id,
/// which is what libdrm then reports and RADV ignores: it names the
/// card from DEV_INFO).
pub const PCI_REVISION: u32 = 0xc0;

pub const AMDGPU_FAMILY_GC_12_0_0: u32 = 152;

pub const DEV_INFO: &[Field] = &[
    Field::U32(d::DEVICE_ID, DEVICE_ID),
    Field::U32(d::CHIP_REV, 0x01),
    Field::U32(d::EXTERNAL_REV, 0x51),
    Field::U32(d::PCI_REV, PCI_REVISION),
    Field::U32(d::FAMILY, AMDGPU_FAMILY_GC_12_0_0),
    Field::U32(d::NUM_SHADER_ENGINES, 4),
    Field::U32(d::NUM_SHADER_ARRAYS_PER_ENGINE, 2),
    Field::U32(d::GPU_COUNTER_FREQ, 100_000),
    Field::U64(d::MAX_ENGINE_CLOCK, 2_460_000),
    Field::U64(d::MAX_MEMORY_CLOCK, 1_258_000),
    Field::U32(d::CU_ACTIVE_NUMBER, 64),
    Field::U32(d::CU_AO_MASK, 0),
    // cu_bitmap[se][sh]: {0xff, 0xff, 0, 0} for each of the four engines.
    Field::U32(d::CU_BITMAP, 0xff),
    Field::U32(d::CU_BITMAP + 4, 0xff),
    Field::U32(d::CU_BITMAP + 16, 0xff),
    Field::U32(d::CU_BITMAP + 20, 0xff),
    Field::U32(d::CU_BITMAP + 32, 0xff),
    Field::U32(d::CU_BITMAP + 36, 0xff),
    Field::U32(d::CU_BITMAP + 48, 0xff),
    Field::U32(d::CU_BITMAP + 52, 0xff),
    Field::U32(d::ENABLED_RB_PIPES_MASK, 0xffff),
    Field::U32(d::NUM_RB_PIPES, 16),
    Field::U32(d::NUM_HW_GFX_CONTEXTS, 8),
    Field::U32(d::PCIE_GEN, 4),
    Field::U64(d::IDS_FLAGS, 0),
    Field::U64(d::VIRTUAL_ADDRESS_OFFSET, 0x10000),
    Field::U64(d::VIRTUAL_ADDRESS_MAX, 0x8000_0000_0000),
    Field::U32(d::VIRTUAL_ADDRESS_ALIGNMENT, 4096),
    Field::U32(d::PTE_FRAGMENT_SIZE, 2_097_152),
    Field::U32(d::GART_PAGE_SIZE, 4096),
    Field::U32(d::CE_RAM_SIZE, 0),
    Field::U32(d::VRAM_TYPE, 9),
    Field::U32(d::VRAM_BIT_WIDTH, 256),
    Field::U32(d::VCE_HARVEST_CONFIG, 0),
    Field::U32(d::GC_DOUBLE_OFFCHIP_LDS_BUF, 64),
    Field::U64(d::PRIM_BUF_GPU_ADDR, 0),
    Field::U64(d::POS_BUF_GPU_ADDR, 0),
    Field::U64(d::CNTL_SB_BUF_GPU_ADDR, 0),
    Field::U64(d::PARAM_BUF_GPU_ADDR, 0),
    Field::U32(d::PRIM_BUF_SIZE, 0),
    Field::U32(d::POS_BUF_SIZE, 0),
    Field::U32(d::CNTL_SB_BUF_SIZE, 0),
    Field::U32(d::PARAM_BUF_SIZE, 0),
    Field::U32(d::WAVE_FRONT_SIZE, 32),
    Field::U32(d::NUM_SHADER_VISIBLE_VGPRS, 1536),
    Field::U32(d::NUM_CU_PER_SH, 8),
    Field::U32(d::NUM_TCC_BLOCKS, 32),
    Field::U32(d::GS_VGT_TABLE_DEPTH, 32),
    Field::U32(d::GS_PRIM_BUFFER_DEPTH, 1792),
    Field::U32(d::MAX_GS_WAVES_PER_VGT, 32),
    Field::U32(d::PCIE_NUM_LANES, 8),
    Field::U64(d::HIGH_VA_OFFSET, 0xffff_8000_0000_0000),
    Field::U64(d::HIGH_VA_MAX, 0xffff_ffff_ffbf_e000),
    Field::U32(d::PA_SC_TILE_STEERING_OVERRIDE, 0),
    Field::U64(d::TCC_DISABLED_MASK, 0),
    Field::U64(d::MIN_ENGINE_CLOCK, 500_000),
    Field::U64(d::MIN_MEMORY_CLOCK, 96_000),
    Field::U32(d::TCP_CACHE_SIZE, 32),
    Field::U32(d::NUM_SQC_PER_WGP, 1),
    Field::U32(d::SQC_DATA_CACHE_SIZE, 16),
    Field::U32(d::SQC_INST_CACHE_SIZE, 32),
    Field::U32(d::GL1C_CACHE_SIZE, 256),
    Field::U32(d::GL2C_CACHE_SIZE, 8192),
    Field::U64(d::MALL_SIZE, 67_108_864),
    Field::U32(d::ENABLED_RB_PIPES_MASK_HI, 0),
];

/// The heaps' total sizes: VRAM, its CPU-visible part, GTT.
pub const VRAM_TOTAL: u64 = 17_095_983_104;
pub const VISIBLE_VRAM_TOTAL: u64 = 268_435_456;
pub const GTT_TOTAL: u64 = 16_785_289_216;

/// The GPU's page count (`max_pfn`): 48 bits of 4 KiB pages.
pub const VM_PAGES: u64 = 1 << 36;

/// MEMORY's answer with `used` bytes per heap (VRAM, visible, GTT): as
/// the shim's, usable = total and max_allocation = 3/4 of it.
pub fn memory(used: [u64; 3]) -> [Heap; 3] {
    let heap = |total: u64, usage: u64| Heap {
        total,
        usable: total,
        usage,
        max_allocation: total * 3 / 4,
    };
    [heap(VRAM_TOTAL, used[0]), heap(VISIBLE_VRAM_TOTAL, used[1]), heap(GTT_TOTAL, used[2])]
}

/// The answer to an INFO query that depends on the device only (not on
/// usage or time), written to `out` (zeroed, the struct's size).
/// Ok(bytes of the answer's struct) or None for a query the backend does
/// not answer.
pub fn info(q: &uapi::Info, out: &mut [u8]) -> Option<usize> {
    use uapi::*;
    match q.query {
        AMDGPU_INFO_ACCEL_WORKING | AMDGPU_INFO_HW_IP_COUNT => {
            // HW_IP_COUNT: 1 for any type, as the shim answers.
            put_u32(out, 0, 1);
            Some(4)
        }
        AMDGPU_INFO_HW_IP_INFO => {
            // query_hw_ip: {type, ip_instance}.
            match q.args[0] {
                AMDGPU_HW_IP_GFX => GFX.encode(out),
                AMDGPU_HW_IP_COMPUTE => COMPUTE.encode(out),
                t if t < AMDGPU_HW_IP_NUM => {}
                _ => return None,
            }
            Some(HW_IP_INFO_SIZE)
        }
        AMDGPU_INFO_FW_VERSION => {
            // query_fw: {fw_type, ip_instance, index}.
            let (ver, feature) = match q.args[0] {
                AMDGPU_INFO_FW_GFX_ME => FW_ME,
                AMDGPU_INFO_FW_GFX_PFP => FW_PFP,
                AMDGPU_INFO_FW_GFX_MEC => FW_MEC,
                t if t <= AMDGPU_INFO_FW_VPE => (0, 0),
                _ => return None,
            };
            put_u32(out, 0, ver);
            put_u32(out, 4, feature);
            Some(FIRMWARE_INFO_SIZE)
        }
        AMDGPU_INFO_DEV_INFO => {
            encode_fields(out, DEV_INFO);
            Some(DEV_INFO_SIZE)
        }
        AMDGPU_INFO_VIDEO_CAPS => Some(VIDEO_CAPS_SIZE),
        _ => None,
    }
}

/// READ_MMR_REG's value of register `reg` (instance `instance`): the
/// table's, or 0 for one it does not know (Some(false)).
pub fn register(reg: u32, instance: u32) -> (u32, bool) {
    MMR_REGS
        .iter()
        .find(|(r, i, _)| *r == reg && *i == instance)
        .map_or((0, false), |(_, _, v)| (*v, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu::uapi::*;

    #[test]
    fn dev_info_is_the_shim_table() {
        let mut out = [0u8; DEV_INFO_SIZE];
        let q = Info {
            out: 1,
            out_size: DEV_INFO_SIZE as u32,
            query: AMDGPU_INFO_DEV_INFO,
            args: [0; 4],
        };
        assert_eq!(info(&q, &mut out), Some(DEV_INFO_SIZE));
        assert_eq!(u32_at(&out, d::DEVICE_ID), 0x7550);
        assert_eq!(u32_at(&out, d::FAMILY), 152);
        assert_eq!(u64_at(&out, d::HIGH_VA_MAX), 0xffff_ffff_ffbf_e000);
        assert_eq!(u64_at(&out, d::MALL_SIZE), 64 << 20);
        assert_eq!(u32_at(&out, d::CU_BITMAP + 52), 0xff);
        assert_eq!(u32_at(&out, d::CU_BITMAP + 56), 0);
        let mut hw = [0u8; HW_IP_INFO_SIZE];
        let q = Info { query: AMDGPU_INFO_HW_IP_INFO, args: [AMDGPU_HW_IP_COMPUTE, 0, 0, 0], ..q };
        info(&q, &mut hw);
        assert_eq!(u32_at(&hw, 24), 0xf);
        let q = Info { args: [AMDGPU_HW_IP_NUM, 0, 0, 0], ..q };
        assert_eq!(info(&q, &mut hw), None);
        assert_eq!(register(0x263e, 0xffff_ffff), (0x0820_0545, true));
        assert_eq!(register(0x263f, 0xffff_ffff), (0, false));
        assert_eq!(memory([1, 2, 3])[2].max_allocation, GTT_TOTAL * 3 / 4);
    }
}
