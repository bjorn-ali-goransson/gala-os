//! The headers of AMD's firmware files (linux-firmware's `amdgpu/`): what
//! the driver reads before handing a file's payload to the card. Each
//! file starts with `common_firmware_header` (its size, header version,
//! IP version, ucode version, payload offset and size); its header
//! version says which longer header follows, and that one says where the
//! file's pieces are (the GFX microcode's instructions and data, the
//! PSP's bootloader pieces, the SMU's power tables, ...).
//!
//! Ported from amdgpu's `amdgpu_ucode.h` (layouts and versions) and the
//! checks of `amdgpu_ucode.c` and `amdgpu_psp.c` (Linux 6.18, AMD's MIT
//! notice: THIRD_PARTY.md). The payloads are AMD's and opaque: this
//! module only finds them. Every offset is checked against the file here
//! (amdgpu checks only that the file's size matches its header's).
//!
//! The header's `crc32` is not the zlib CRC-32 of the payload (the
//! pinned gfx1201 files disagree with it), and amdgpu does not check it
//! either: it is read and kept, not checked.

/// Why a file was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Shorter than its header, or than the header says.
    Short,
    /// `size_bytes` is not the file's size (amdgpu_ucode_validate).
    Size,
    /// A header version this module has no layout for.
    Version(u16, u16),
    /// A piece outside the file.
    Bounds,
}

/// A piece of a file: its bytes' range in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece {
    pub offset: usize,
    pub size: usize,
}

impl Piece {
    fn checked(file: &[u8], offset: u64, size: u64) -> Result<Piece, Error> {
        let end = offset.checked_add(size).ok_or(Error::Bounds)?;
        if end > file.len() as u64 {
            return Err(Error::Bounds);
        }
        Ok(Piece { offset: offset as usize, size: size as usize })
    }

    pub fn bytes<'a>(&self, file: &'a [u8]) -> &'a [u8] {
        &file[self.offset..self.offset + self.size]
    }
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, Error> {
    let s = b.get(at..at + 2).ok_or(Error::Short)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, Error> {
    let s = b.get(at..at + 4).ok_or(Error::Short)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// `common_firmware_header`, 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Common {
    pub size: u32,
    pub header_size: u32,
    pub header_major: u16,
    pub header_minor: u16,
    pub ip_major: u16,
    pub ip_minor: u16,
    pub ucode_version: u32,
    /// The payload (`ucode_size_bytes` at `ucode_array_offset_bytes`).
    pub ucode: Piece,
    pub crc32: u32,
}

pub const COMMON_SIZE: usize = 32;

/// The common header of `file`, checked as amdgpu_ucode_validate does
/// (the file's size is the header's) and its payload in the file.
pub fn common(file: &[u8]) -> Result<Common, Error> {
    if file.len() < COMMON_SIZE {
        return Err(Error::Short);
    }
    let size = u32_at(file, 0)?;
    if size as usize != file.len() {
        return Err(Error::Size);
    }
    let header_size = u32_at(file, 4)?;
    if (header_size as usize) < COMMON_SIZE || header_size as usize > file.len() {
        return Err(Error::Short);
    }
    Ok(Common {
        size,
        header_size,
        header_major: u16_at(file, 8)?,
        header_minor: u16_at(file, 10)?,
        ip_major: u16_at(file, 12)?,
        ip_minor: u16_at(file, 14)?,
        ucode_version: u32_at(file, 16)?,
        ucode: Piece::checked(file, u64::from(u32_at(file, 24)?), u64::from(u32_at(file, 20)?))?,
        crc32: u32_at(file, 28)?,
    })
}

/// The longer header's field `n` (a u32, counting from the end of the
/// common header), inside the header's stated size.
fn field(file: &[u8], c: &Common, n: usize) -> Result<u32, Error> {
    let at = COMMON_SIZE + 4 * n;
    if at + 4 > c.header_size as usize {
        return Err(Error::Short);
    }
    u32_at(file, at)
}

fn version(c: &Common, major: u16, minor: u16) -> Result<(), Error> {
    if (c.header_major, c.header_minor) != (major, minor) {
        return Err(Error::Version(c.header_major, c.header_minor));
    }
    Ok(())
}

/// A GFX microcode with RS64 cores (PFP, ME, MEC on gfx11/12):
/// `gfx_firmware_header_v2_0`. Offsets are from the file's start
/// (gfx_v12_0's backdoor autoload adds them to the file's data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GfxV2 {
    pub common: Common,
    pub feature_version: u32,
    pub ucode: Piece,
    pub data: Piece,
    pub start_addr: u64,
}

pub fn gfx_v2(file: &[u8]) -> Result<GfxV2, Error> {
    let c = common(file)?;
    version(&c, 2, 0)?;
    let f = |n| field(file, &c, n);
    Ok(GfxV2 {
        common: c,
        feature_version: f(0)?,
        ucode: Piece::checked(file, u64::from(f(2)?), u64::from(f(1)?))?,
        data: Piece::checked(file, u64::from(f(4)?), u64::from(f(3)?))?,
        start_addr: u64::from(f(5)?) | (u64::from(f(6)?) << 32),
    })
}

/// The MES firmware: `mes_firmware_header_v1_0`. Offsets are from the
/// file's start (amdgpu_mes.c uses them as they are).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MesV1 {
    pub common: Common,
    pub ucode_version: u32,
    pub ucode: Piece,
    pub data_version: u32,
    pub data: Piece,
    pub ucode_start: u64,
    pub data_start: u64,
}

pub fn mes_v1(file: &[u8]) -> Result<MesV1, Error> {
    let c = common(file)?;
    version(&c, 1, 0)?;
    let f = |n| field(file, &c, n);
    Ok(MesV1 {
        common: c,
        ucode_version: f(0)?,
        ucode: Piece::checked(file, u64::from(f(2)?), u64::from(f(1)?))?,
        data_version: f(3)?,
        data: Piece::checked(file, u64::from(f(5)?), u64::from(f(4)?))?,
        ucode_start: u64::from(f(6)?) | (u64::from(f(7)?) << 32),
        data_start: u64::from(f(8)?) | (u64::from(f(9)?) << 32),
    })
}

/// SDMA v6/v7's firmware: `sdma_firmware_header_v3_0`. The offset is
/// from the file's start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdmaV3 {
    pub common: Common,
    pub feature_version: u32,
    pub ucode: Piece,
}

pub fn sdma_v3(file: &[u8]) -> Result<SdmaV3, Error> {
    let c = common(file)?;
    version(&c, 3, 0)?;
    let f = |n| field(file, &c, n);
    Ok(SdmaV3 {
        common: c,
        feature_version: f(0)?,
        ucode: Piece::checked(file, u64::from(f(1)?), u64::from(f(2)?))?,
    })
}

/// The IMU's firmware: `imu_firmware_header_v1_0`, its IRAM and DRAM
/// images, from the payload's start (amdgpu_ucode_init_single_fw puts
/// the DRAM image right after the IRAM one, as the offsets say).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImuV1 {
    pub common: Common,
    pub iram: Piece,
    pub dram: Piece,
}

pub fn imu_v1(file: &[u8]) -> Result<ImuV1, Error> {
    let c = common(file)?;
    version(&c, 1, 0)?;
    let base = c.ucode.offset as u64;
    let f = |n| field(file, &c, n);
    Ok(ImuV1 {
        common: c,
        iram: Piece::checked(file, base + u64::from(f(1)?), u64::from(f(0)?))?,
        dram: Piece::checked(file, base + u64::from(f(3)?), u64::from(f(2)?))?,
    })
}

/// The SMU's firmware: `smc_firmware_header_v2_0` (one soft power play
/// table) or v2_1 (a list of them by id). Offsets from the file's start
/// (amdgpu_smu's smu_v14_0_setup_pptable adds the header's start).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Smc {
    pub common: Common,
    pub ucode_start_addr: u32,
    /// v2.0: the one table; v2.1: none here (`smc_pptable`).
    pub pptable: Option<Piece>,
    /// v2.1: the count of `smc_soft_pptable_entry` and where they are.
    pub pptable_entries: Option<(u32, usize)>,
}

pub fn smc(file: &[u8]) -> Result<Smc, Error> {
    let c = common(file)?;
    let f = |n| field(file, &c, n);
    let (pptable, entries) = match (c.header_major, c.header_minor) {
        (2, 0) => (Some(Piece::checked(file, u64::from(f(1)?), u64::from(f(2)?))?), None),
        (2, 1) => {
            let (count, at) = (f(1)?, f(2)?);
            Piece::checked(file, u64::from(at), u64::from(count) * 12)?;
            (None, Some((count, at as usize)))
        }
        (1, 0) => (None, None),
        (a, b) => return Err(Error::Version(a, b)),
    };
    Ok(Smc { common: c, ucode_start_addr: f(0)?, pptable, pptable_entries: entries })
}

/// A v2.1 SMU file's table of id `id` (`smc_soft_pptable_entry`).
pub fn smc_pptable(file: &[u8], s: &Smc, id: u32) -> Result<Option<Piece>, Error> {
    let Some((count, at)) = s.pptable_entries else { return Ok(None) };
    for i in 0..count as usize {
        let e = at + 12 * i;
        if u32_at(file, e)? == id {
            return Piece::checked(
                file,
                u64::from(u32_at(file, e + 4)?),
                u64::from(u32_at(file, e + 8)?),
            )
            .map(Some);
        }
    }
    Ok(None)
}

/// The RLC firmware's v2.0 fields gala needs to place it: the jump table
/// and the register lists' places (`rlc_firmware_header_v2_0`, shared by
/// v2.1 to v2.4), and v2.2's IRAM and DRAM images.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rlc {
    pub common: Common,
    pub feature_version: u32,
    pub save_and_restore_offset: u32,
    pub clear_state_descriptor_offset: u32,
    pub reg_list_format: Piece,
    pub reg_list: Piece,
    /// v2.2 and later: the IRAM and DRAM images (offsets from the file's
    /// start, as gfx_v12_0 reads them).
    pub iram: Option<Piece>,
    pub dram: Option<Piece>,
}

pub fn rlc(file: &[u8]) -> Result<Rlc, Error> {
    let c = common(file)?;
    if c.header_major != 2 || c.header_minor > 5 {
        return Err(Error::Version(c.header_major, c.header_minor));
    }
    let f = |n| field(file, &c, n);
    // v2.0's 18 fields, then v2.1's 13; v2.2 adds four.
    let (iram, dram) = if c.header_minor >= 2 {
        (
            Some(Piece::checked(file, u64::from(f(32)?), u64::from(f(31)?))?),
            Some(Piece::checked(file, u64::from(f(34)?), u64::from(f(33)?))?),
        )
    } else {
        (None, None)
    };
    Ok(Rlc {
        common: c,
        feature_version: f(0)?,
        save_and_restore_offset: f(3)?,
        clear_state_descriptor_offset: f(4)?,
        reg_list_format: Piece::checked(file, u64::from(f(11)?), u64::from(f(10)?))?,
        reg_list: Piece::checked(file, u64::from(f(13)?), u64::from(f(12)?))?,
        iram,
        dram,
    })
}

/// `psp_fw_type`: the pieces of a v2 PSP (SOS) file.
pub mod psp_type {
    pub const SOS: u32 = 1;
    pub const SYS_DRV: u32 = 2;
    pub const KDB: u32 = 3;
    pub const TOC: u32 = 4;
    pub const SPL: u32 = 5;
    pub const RL: u32 = 6;
    pub const SOC_DRV: u32 = 7;
    pub const INTF_DRV: u32 = 8;
    pub const DBG_DRV: u32 = 9;
    pub const RAS_DRV: u32 = 10;
    pub const IPKEYMGR_DRV: u32 = 11;
    pub const SPDM_DRV: u32 = 12;

    pub fn name(t: u32) -> &'static str {
        match t {
            SOS => "sos",
            SYS_DRV => "sys_drv",
            KDB => "kdb",
            TOC => "toc",
            SPL => "spl",
            RL => "rl",
            SOC_DRV => "soc_drv",
            INTF_DRV => "intf_drv",
            DBG_DRV => "dbg_drv",
            RAS_DRV => "ras_drv",
            IPKEYMGR_DRV => "ipkeymgr_drv",
            SPDM_DRV => "spdm_drv",
            _ => "?",
        }
    }
}

/// `ta_fw_type`: the trusted applications of a v2 TA file.
pub mod ta_type {
    pub const ASD: u32 = 1;
    pub const XGMI: u32 = 2;
    pub const RAS: u32 = 3;
    pub const HDCP: u32 = 4;
    pub const DTM: u32 = 5;
    pub const RAP: u32 = 6;
    pub const SECUREDISPLAY: u32 = 7;
    pub const XGMI_AUX: u32 = 8;
}

/// One piece of a v2 PSP or TA file (`psp_fw_bin_desc`): its type, its
/// version, and its bytes (the offset is from the payload's start, as
/// parse_sos_bin_descriptor adds it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PspBin {
    pub fw_type: u32,
    pub version: u32,
    pub piece: Piece,
}

/// The most pieces gala reads from one file (the pinned SOS has 11).
pub const MAX_PSP_BINS: usize = 16;

/// A v2.0 or v2.1 PSP file, or a v2.0 TA file (the same layout:
/// `psp_firmware_header_v2_0`, `ta_firmware_header_v2_0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PspV2 {
    pub common: Common,
    pub bins: [PspBin; MAX_PSP_BINS],
    pub count: usize,
}

impl PspV2 {
    pub fn bins(&self) -> &[PspBin] {
        &self.bins[..self.count]
    }

    pub fn find(&self, fw_type: u32) -> Option<&PspBin> {
        self.bins().iter().find(|b| b.fw_type == fw_type)
    }
}

pub fn psp_v2(file: &[u8]) -> Result<PspV2, Error> {
    let c = common(file)?;
    // v2.1 has psp_aux_fw_bin_index before the list.
    let first = match (c.header_major, c.header_minor) {
        (2, 0) => 1,
        (2, 1) => 2,
        (a, b) => return Err(Error::Version(a, b)),
    };
    let count = field(file, &c, 0)? as usize;
    if count > MAX_PSP_BINS {
        return Err(Error::Bounds);
    }
    let empty = PspBin { fw_type: 0, version: 0, piece: Piece { offset: 0, size: 0 } };
    let mut bins = [empty; MAX_PSP_BINS];
    let base = c.ucode.offset as u64;
    for (i, b) in bins.iter_mut().take(count).enumerate() {
        let at = COMMON_SIZE + 4 * first + 16 * i;
        *b = PspBin {
            fw_type: u32_at(file, at)?,
            version: u32_at(file, at + 4)?,
            piece: Piece::checked(
                file,
                base + u64::from(u32_at(file, at + 8)?),
                u64::from(u32_at(file, at + 12)?),
            )?,
        };
    }
    Ok(PspV2 { common: c, bins, count })
}

/// A chip's TOC file (`<chip>_toc.bin`, `psp_firmware_header_v1_0`): the
/// table of contents of the firmware the PSP loads for the RLC's
/// autoload, which the driver hands to the PSP whole
/// (GFX_CMD_ID_LOAD_TOC) and the PSP reads. Its contents are the PSP's
/// format, which no MIT source describes: gala, like amdgpu, finds the
/// table and its versions and does not look inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Toc {
    pub common: Common,
    /// psp_init_toc_microcode: `header.ucode_version`.
    pub fw_version: u32,
    /// `sos.fw_version`.
    pub feature_version: u32,
    /// The table: `ucode_size_bytes` at `ucode_array_offset_bytes`.
    pub table: Piece,
}

pub fn toc(file: &[u8]) -> Result<Toc, Error> {
    let c = common(file)?;
    if c.header_major != 1 {
        return Err(Error::Version(c.header_major, c.header_minor));
    }
    Ok(Toc {
        common: c,
        fw_version: c.ucode_version,
        feature_version: field(file, &c, 0)?,
        table: c.ucode,
    })
}

#[cfg(test)]
mod tests {
    //! Against the pinned linux-firmware files of a gfx1201 (PREBUILT
    //! `amdgpu-firmware`, `GALA_AMDGPU_FIRMWARE` the directory): they are
    //! not in the repository. Without the variable these tests check the
    //! synthetic files only and say so.
    use super::*;
    use alloc::vec::Vec;

    fn pinned(name: &str) -> Option<Vec<u8>> {
        extern crate std;
        let dir = std::env::var("GALA_AMDGPU_FIRMWARE").ok()?;
        let path = std::format!("{dir}/amdgpu/{name}");
        Some(std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}")))
    }

    fn skipped(what: &str) {
        extern crate std;
        std::eprintln!("firmware: {what}: GALA_AMDGPU_FIRMWARE unset, the pinned files not read");
    }

    fn header(size: u32, hs: u32, major: u16, minor: u16, uoff: u32, usz: u32) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [size, hs] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        for v in [major, minor, 12, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        for v in [7, usz, uoff, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b
    }

    #[test]
    fn the_common_header_is_checked() {
        let mut f = header(64, 32, 1, 0, 32, 32);
        f.resize(64, 0xaa);
        let c = common(&f).unwrap();
        assert_eq!((c.header_major, c.ip_major, c.ucode_version), (1, 12, 7));
        assert_eq!(c.ucode, Piece { offset: 32, size: 32 });
        assert_eq!(common(&f[..63]), Err(Error::Size));
        let mut g = header(64, 32, 1, 0, 40, 32);
        g.resize(64, 0);
        assert_eq!(common(&g), Err(Error::Bounds));
        let mut g = header(64, 32, 1, 0, u32::MAX, 32);
        g.resize(64, 0);
        assert_eq!(common(&g), Err(Error::Bounds));
        assert_eq!(common(&f[..16]), Err(Error::Short));
        // A longer header's field past its stated header size.
        assert_eq!(sdma_v3(&f), Err(Error::Version(1, 0)));
        let mut g = header(64, 36, 3, 0, 32, 32);
        g.resize(64, 0);
        assert_eq!(sdma_v3(&g), Err(Error::Short));
    }

    #[test]
    fn gfx1201_cp_microcode() {
        let Some(me) = pinned("gc_12_0_1_me.bin") else { return skipped("me") };
        let h = gfx_v2(&me).unwrap();
        assert_eq!((h.common.ip_major, h.common.ip_minor, h.common.ucode_version), (12, 0, 0xc26));
        assert_eq!(h.common.header_size, 60);
        assert_eq!(
            (h.ucode.size, h.data.size, h.start_addr),
            (201_152, 66_192, 0x7_0000_0000_3000)
        );
        for (name, ver) in [("gc_12_0_1_pfp.bin", 0xc94), ("gc_12_0_1_mec.bin", 0xda2)] {
            let f = pinned(name).unwrap();
            let h = gfx_v2(&f).unwrap();
            assert_eq!(h.common.ucode_version, ver, "{name}");
            // The instructions then the data: the whole payload.
            assert_eq!(h.ucode.offset, h.common.ucode.offset, "{name}");
            assert_eq!(h.data.offset, h.ucode.offset + h.ucode.size, "{name}");
            assert_eq!(h.data.offset + h.data.size, f.len(), "{name}");
        }
    }

    #[test]
    fn gfx1201_mes_imu_rlc_sdma_smu() {
        let Some(mes) = pinned("gc_12_0_1_mes.bin") else { return skipped("mes") };
        let m = mes_v1(&mes).unwrap();
        assert_eq!(m.common.header_size, 72);
        assert_eq!((m.ucode.offset, m.ucode.size), (256, 118_992));
        assert_eq!(m.data.offset + m.data.size, mes.len());
        for name in ["gc_12_0_1_mes1.bin", "gc_12_0_1_uni_mes.bin"] {
            mes_v1(&pinned(name).unwrap()).unwrap();
        }
        let imu = imu_v1(&pinned("gc_12_0_1_imu.bin").unwrap()).unwrap();
        assert_eq!(imu.common.ucode_version, 0x0c30_2b00);
        assert_eq!((imu.iram.size, imu.dram.offset), (66_048, 256 + 66_048));
        let rlc_file = pinned("gc_12_0_1_rlc.bin").unwrap();
        let r = rlc(&rlc_file).unwrap();
        assert_eq!((r.common.header_major, r.common.header_minor), (2, 2));
        let (iram, dram) = (r.iram.unwrap(), r.dram.unwrap());
        assert_eq!((iram.size, dram.offset), (66_048, iram.offset + iram.size));
        assert_eq!(dram.offset + dram.size, rlc_file.len());
        let sdma = sdma_v3(&pinned("sdma_7_0_1.bin").unwrap()).unwrap();
        assert_eq!((sdma.common.ip_major, sdma.common.ucode_version), (7, 0x0079_8e96));
        assert_eq!((sdma.ucode.offset, sdma.ucode.size), (256, 46_848));
        let smu_file = pinned("smu_14_0_3.bin").unwrap();
        let s = smc(&smu_file).unwrap();
        assert_eq!((s.common.ip_major, s.common.ucode_version), (14, 0x0068_5000));
        match (s.common.header_minor, s.pptable, s.pptable_entries) {
            (0, Some(p), None) => assert!(p.size > 0),
            (1, None, Some((n, _))) => assert!(n > 0),
            other => panic!("smu header {other:?}"),
        }
    }

    #[test]
    fn gfx1201_psp_sos_ta_and_toc() {
        let Some(sos) = pinned("psp_14_0_3_sos.bin") else { return skipped("psp") };
        let p = psp_v2(&sos).unwrap();
        assert_eq!(p.count, 11);
        for t in [psp_type::SOS, psp_type::SYS_DRV, psp_type::KDB, psp_type::TOC, psp_type::SPL] {
            assert!(p.find(t).is_some_and(|b| b.piece.size > 0), "{}", psp_type::name(t));
        }
        assert_eq!(p.find(psp_type::SOS).unwrap().version, 0x003a_1214);
        let ta = psp_v2(&pinned("psp_14_0_3_ta.bin").unwrap()).unwrap();
        assert_eq!(ta.count, 4);
        assert!(ta.find(ta_type::ASD).is_some() && ta.find(ta_type::DTM).is_some());
        let toc_file = pinned("gc_12_0_1_toc.bin").unwrap();
        let t = toc(&toc_file).unwrap();
        assert_eq!((t.fw_version, t.table.size), (0xb, 1792));
    }
}
