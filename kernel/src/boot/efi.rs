//! UEFI's runtime services as the bootloader leaves them (ARCHITECTURE
//! "UEFI runtime services"), written from the UEFI specification (2.10:
//! 4.3 the EFI system table, 4.5 the runtime services table, 7.2 the
//! memory map's EFI_MEMORY_DESCRIPTOR) and Limine's protocol (the EFI
//! system table and EFI memory map requests, base revision 5's mapping
//! guarantees).
//!
//! Limine exits boot services and does not call SetVirtualAddressMap, so
//! the firmware is in physical mode: its runtime services are entered at
//! their physical addresses with every runtime region identity-mapped
//! (`arch::efi`). What is read here, at boot while the bootloader's memory
//! is still there: the system table (checked by its signature), the
//! runtime services table it points at (checked by its own) and the three
//! variable services' entries, and every memory map descriptor with
//! EFI_MEMORY_RUNTIME (the regions the firmware may touch during a call).
//! The parsers are pure, for the host tests.

use core::fmt;
use core::fmt::Write as _;

/// EFI_SYSTEM_TABLE_SIGNATURE ("IBI SYST").
pub const SYSTEM_TABLE_SIGNATURE: u64 = 0x5453_5953_2049_4249;
/// EFI_RUNTIME_SERVICES_SIGNATURE ("RUNTSERV").
pub const RUNTIME_SERVICES_SIGNATURE: u64 = 0x5652_4553_544e_5552;
/// EFI_MEMORY_RUNTIME: the region is the firmware's at runtime.
pub const MEMORY_RUNTIME: u64 = 1 << 63;
/// EFI_MEMORY_UC and EFI_MEMORY_WB: the cacheability the region allows.
pub const MEMORY_UC: u64 = 1;
pub const MEMORY_WB: u64 = 8;
/// EfiRuntimeServicesCode, EfiRuntimeServicesData, EfiMemoryMappedIO,
/// EfiMemoryMappedIOPortSpace.
pub const RUNTIME_CODE: u32 = 5;
pub const RUNTIME_DATA: u32 = 6;
pub const MMIO: u32 = 11;
pub const MMIO_PORT_SPACE: u32 = 12;

/// EFI_STATUS values (UEFI 2.10, Appendix D): an error is its number with
/// the top bit set.
pub mod status {
    const ERROR: u64 = 1 << 63;
    pub const SUCCESS: u64 = 0;
    pub const INVALID_PARAMETER: u64 = ERROR | 2;
    pub const UNSUPPORTED: u64 = ERROR | 3;
    pub const BAD_BUFFER_SIZE: u64 = ERROR | 4;
    pub const BUFFER_TOO_SMALL: u64 = ERROR | 5;
    pub const DEVICE_ERROR: u64 = ERROR | 7;
    pub const WRITE_PROTECTED: u64 = ERROR | 8;
    pub const OUT_OF_RESOURCES: u64 = ERROR | 9;
    pub const NOT_FOUND: u64 = ERROR | 14;
    pub const ACCESS_DENIED: u64 = ERROR | 15;
    pub const SECURITY_VIOLATION: u64 = ERROR | 26;

    /// The status's name, for the log.
    pub fn name(s: u64) -> &'static str {
        match s {
            SUCCESS => "EFI_SUCCESS",
            INVALID_PARAMETER => "EFI_INVALID_PARAMETER",
            UNSUPPORTED => "EFI_UNSUPPORTED",
            BAD_BUFFER_SIZE => "EFI_BAD_BUFFER_SIZE",
            BUFFER_TOO_SMALL => "EFI_BUFFER_TOO_SMALL",
            DEVICE_ERROR => "EFI_DEVICE_ERROR",
            WRITE_PROTECTED => "EFI_WRITE_PROTECTED",
            OUT_OF_RESOURCES => "EFI_OUT_OF_RESOURCES",
            NOT_FOUND => "EFI_NOT_FOUND",
            ACCESS_DENIED => "EFI_ACCESS_DENIED",
            SECURITY_VIOLATION => "EFI_SECURITY_VIOLATION",
            _ => "another EFI_STATUS",
        }
    }
}

/// EFI_GLOBAL_VARIABLE, {8BE4DF61-93CA-11D2-AA0D-00E098032B8C}, as its
/// bytes (EFI_GUID's layout, Windows' GUID's too).
pub const GLOBAL_VARIABLE: [u8; 16] = [
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
];

/// `BootCurrent`: the boot option the firmware booted (UEFI 3.3, a
/// UINT16), in UTF-16 without the NUL.
pub const BOOT_CURRENT: [u16; 11] = [
    b'B' as u16,
    b'o' as u16,
    b'o' as u16,
    b't' as u16,
    b'C' as u16,
    b'u' as u16,
    b'r' as u16,
    b'r' as u16,
    b'e' as u16,
    b'n' as u16,
    b't' as u16,
];

/// `Boot####` for option `n` (four upper-case hex digits), in UTF-16.
pub fn boot_option_name(n: u16) -> [u16; 8] {
    let mut name = [b'B' as u16, b'o' as u16, b'o' as u16, b't' as u16, 0, 0, 0, 0];
    for (i, unit) in name[4..].iter_mut().enumerate() {
        let digit = (n >> (12 - 4 * i)) & 0xf;
        *unit = u16::from(b"0123456789ABCDEF"[usize::from(digit)]);
    }
    name
}

/// An EFI_LOAD_OPTION's Description (UEFI 3.1.3: after Attributes and
/// FilePathListLength, a NUL-terminated UTF-16 string): its units, up to
/// `out`'s length. None: no NUL in the option.
pub fn load_option_description(option: &[u8], out: &mut [u16]) -> Option<usize> {
    let units = option.get(6..)?.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    let mut n = 0;
    for u in units {
        if u == 0 {
            return Some(n);
        }
        if n < out.len() {
            out[n] = u;
            n += 1;
        }
    }
    None
}

/// UTF-16 as text (a unit that is not a character as U+FFFD).
pub struct Utf16Text<'a>(pub &'a [u16]);

impl fmt::Display for Utf16Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in core::char::decode_utf16(self.0.iter().copied()) {
            f.write_char(c.unwrap_or(core::char::REPLACEMENT_CHARACTER))?;
        }
        Ok(())
    }
}

/// A GUID's bytes as its registry form, `{8BE4DF61-93CA-11D2-...}`.
pub struct GuidText<'a>(pub &'a [u8; 16]);

impl fmt::Display for GuidText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = self.0;
        write!(
            f,
            "{{{:08X}-{:04X}-{:04X}-",
            u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
            u16::from_le_bytes([g[4], g[5]]),
            u16::from_le_bytes([g[6], g[7]])
        )?;
        for (i, b) in g[8..].iter().enumerate() {
            if i == 2 {
                f.write_str("-")?;
            }
            write!(f, "{b:02X}")?;
        }
        f.write_str("}")
    }
}

/// The most runtime regions kept (OVMF has about a dozen; a machine with
/// more is told so rather than half-mapped).
pub const MAX_REGIONS: usize = 64;
const PAGE: u64 = 4096;

/// One region the firmware owns at runtime.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Region {
    /// EFI_MEMORY_TYPE.
    pub kind: u32,
    pub phys: u64,
    pub pages: u64,
    /// EFI_MEMORY_* attributes.
    pub attribute: u64,
}

impl Region {
    pub fn end(&self) -> u64 {
        self.phys.saturating_add(self.pages.saturating_mul(PAGE))
    }

    /// Device memory (uncached, never executed).
    pub fn is_mmio(&self) -> bool {
        matches!(self.kind, MMIO | MMIO_PORT_SPACE)
            || self.attribute & MEMORY_WB == 0 && self.attribute & MEMORY_UC != 0
    }
}

/// What the runtime services are: where their table is, the
/// specification's revision, the firmware's vendor, the variable
/// services' physical entry points and the runtime regions.
#[derive(Clone, Copy)]
pub struct Runtime {
    pub table_phys: u64,
    /// EFI_SYSTEM_TABLE's Hdr.Revision (major << 16 | minor).
    pub revision: u32,
    /// The first characters of FirmwareVendor (ASCII; `?` for others).
    pub vendor: [u8; 32],
    pub vendor_len: usize,
    pub get_variable: u64,
    pub get_next_variable_name: u64,
    pub set_variable: u64,
    pub regions: [Region; MAX_REGIONS],
    pub count: usize,
}

impl Runtime {
    pub fn regions(&self) -> &[Region] {
        &self.regions[..self.count]
    }

    pub fn vendor(&self) -> &str {
        core::str::from_utf8(&self.vendor[..self.vendor_len]).unwrap_or("?")
    }

    /// Bytes of the runtime regions, all of them.
    pub fn bytes(&self) -> u64 {
        self.regions().iter().map(|r| r.pages * PAGE).sum()
    }
}

/// Why there are no runtime services to call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    /// Booted by a BIOS (or nothing told the firmware's kind).
    NotUefi,
    /// A kernel that came up through a handover (the record carries no
    /// firmware tables).
    Handover,
    /// No system table or memory map from the bootloader.
    NoResponse(&'static str),
    /// What was there is not what the specification says.
    Bad(&'static str),
    /// More runtime regions than MAX_REGIONS.
    TooManyRegions(usize),
}

impl fmt::Display for Missing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Missing::NotUefi => write!(f, "the firmware is not UEFI"),
            Missing::Handover => {
                write!(f, "a kernel that came up through a handover has no firmware tables")
            }
            Missing::NoResponse(what) => write!(f, "the bootloader gave no {what}"),
            Missing::Bad(why) => write!(f, "{why}"),
            Missing::TooManyRegions(n) => {
                write!(f, "{n} runtime regions, more than the {MAX_REGIONS} kept")
            }
        }
    }
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The bytes of EFI_SYSTEM_TABLE read (x64 and AArch64 alike: 120).
pub const SYSTEM_TABLE_LEN: usize = 120;
/// The bytes of EFI_RUNTIME_SERVICES read: its header and up to
/// SetVariable.
pub const RUNTIME_TABLE_LEN: usize = 96;

/// EFI_SYSTEM_TABLE: its revision, FirmwareVendor's and RuntimeServices'
/// (physical) addresses.
pub fn parse_system_table(st: &[u8]) -> Result<(u32, u64, u64), Missing> {
    if u64_at(st, 0) != Some(SYSTEM_TABLE_SIGNATURE) {
        return Err(Missing::Bad("the EFI system table's signature is wrong"));
    }
    let revision = u32_at(st, 8).ok_or(Missing::Bad("a short EFI system table"))?;
    let header = u32_at(st, 12).ok_or(Missing::Bad("a short EFI system table"))?;
    if (header as usize) < SYSTEM_TABLE_LEN {
        return Err(Missing::Bad("the EFI system table is shorter than the specification's"));
    }
    let vendor = u64_at(st, 24).unwrap_or(0);
    let runtime = u64_at(st, 88).ok_or(Missing::Bad("a short EFI system table"))?;
    if runtime == 0 {
        return Err(Missing::Bad("the EFI system table has no runtime services"));
    }
    Ok((revision, vendor, runtime))
}

/// EFI_RUNTIME_SERVICES: GetVariable's, GetNextVariableName's and
/// SetVariable's (physical) entries.
pub fn parse_runtime_table(rt: &[u8]) -> Result<[u64; 3], Missing> {
    if u64_at(rt, 0) != Some(RUNTIME_SERVICES_SIGNATURE) {
        return Err(Missing::Bad("the runtime services table's signature is wrong"));
    }
    let header = u32_at(rt, 12).ok_or(Missing::Bad("a short runtime services table"))?;
    if (header as usize) < RUNTIME_TABLE_LEN {
        return Err(Missing::Bad("the runtime services table is too short for the variables"));
    }
    // Hdr (24), GetTime, SetTime, GetWakeupTime, SetWakeupTime,
    // SetVirtualAddressMap, ConvertPointer, GetVariable (72),
    // GetNextVariableName (80), SetVariable (88).
    let at = |o| u64_at(rt, o).ok_or(Missing::Bad("a short runtime services table"));
    let services = [at(72)?, at(80)?, at(88)?];
    if services.contains(&0) {
        return Err(Missing::Bad("a variable service's entry is null"));
    }
    Ok(services)
}

/// The descriptors of the firmware's memory map (`map`, descriptors of
/// `desc_size` bytes) with EFI_MEMORY_RUNTIME, into `out`: how many.
pub fn runtime_regions(
    map: &[u8],
    desc_size: usize,
    out: &mut [Region; MAX_REGIONS],
) -> Result<usize, Missing> {
    // Type (4), pad, PhysicalStart, VirtualStart, NumberOfPages,
    // Attribute: 40 bytes at least.
    if desc_size < 40 {
        return Err(Missing::Bad("the EFI memory map's descriptors are too short"));
    }
    let mut n = 0;
    for d in map.chunks_exact(desc_size) {
        let attribute = u64_at(d, 32).unwrap_or(0);
        if attribute & MEMORY_RUNTIME == 0 {
            continue;
        }
        let r = Region {
            kind: u32_at(d, 0).unwrap_or(0),
            phys: u64_at(d, 8).unwrap_or(0),
            pages: u64_at(d, 24).unwrap_or(0),
            attribute,
        };
        if !r.phys.is_multiple_of(PAGE) || r.pages == 0 || r.end() >= 1 << 47 {
            return Err(Missing::Bad(
                "a runtime region is not page-aligned or lies past what an identity map reaches",
            ));
        }
        // Counted past the end, for the refusal's words.
        if n >= MAX_REGIONS {
            n += 1;
            continue;
        }
        out[n] = r;
        n += 1;
    }
    if n > MAX_REGIONS {
        return Err(Missing::TooManyRegions(n));
    }
    if n == 0 {
        return Err(Missing::Bad("the EFI memory map has no runtime regions"));
    }
    Ok(n)
}

/// Whether `entry` lies in a runtime region the firmware may execute
/// (runtime services code): the only place a call may be made to.
pub fn entry_in_code(regions: &[Region], entry: u64) -> bool {
    regions.iter().any(|r| r.kind == RUNTIME_CODE && (r.phys..r.end()).contains(&entry))
}

/// Puts the pieces together, checking each service's entry against the
/// code regions.
pub fn runtime(
    table_phys: u64,
    revision: u32,
    vendor: &[u16],
    services: [u64; 3],
    regions: [Region; MAX_REGIONS],
    count: usize,
) -> Result<Runtime, Missing> {
    let rt = Runtime {
        table_phys,
        revision,
        vendor: [0; 32],
        vendor_len: 0,
        get_variable: services[0],
        get_next_variable_name: services[1],
        set_variable: services[2],
        regions,
        count,
    };
    if !services.iter().all(|&s| entry_in_code(rt.regions(), s)) {
        return Err(Missing::Bad("a variable service's entry is outside the runtime code"));
    }
    let mut rt = rt;
    for &u in vendor.iter().take_while(|&&u| u != 0).take(rt.vendor.len()) {
        rt.vendor[rt.vendor_len] = u8::try_from(u)
            .ok()
            .filter(u8::is_ascii_graphic)
            .unwrap_or(if u == u16::from(b' ') { b' ' } else { b'?' });
        rt.vendor_len += 1;
    }
    Ok(rt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system_table(runtime: u64) -> [u8; SYSTEM_TABLE_LEN] {
        let mut st = [0u8; SYSTEM_TABLE_LEN];
        st[0..8].copy_from_slice(&SYSTEM_TABLE_SIGNATURE.to_le_bytes());
        st[8..12].copy_from_slice(&((2 << 16) | 70u32).to_le_bytes());
        st[12..16].copy_from_slice(&(SYSTEM_TABLE_LEN as u32).to_le_bytes());
        st[24..32].copy_from_slice(&0x7f00_0000u64.to_le_bytes());
        st[88..96].copy_from_slice(&runtime.to_le_bytes());
        st
    }

    fn runtime_table(services: [u64; 3]) -> [u8; 136] {
        let mut rt = [0u8; 136];
        rt[0..8].copy_from_slice(&RUNTIME_SERVICES_SIGNATURE.to_le_bytes());
        rt[12..16].copy_from_slice(&136u32.to_le_bytes());
        for (i, s) in services.iter().enumerate() {
            rt[72 + 8 * i..80 + 8 * i].copy_from_slice(&s.to_le_bytes());
        }
        rt
    }

    fn descriptor(kind: u32, phys: u64, pages: u64, attribute: u64) -> [u8; 48] {
        let mut d = [0u8; 48];
        d[0..4].copy_from_slice(&kind.to_le_bytes());
        d[8..16].copy_from_slice(&phys.to_le_bytes());
        d[24..32].copy_from_slice(&pages.to_le_bytes());
        d[32..40].copy_from_slice(&attribute.to_le_bytes());
        d
    }

    #[test]
    fn a_boot_option_is_named_and_described() {
        use std::string::ToString;
        use std::vec;
        use std::vec::Vec;
        assert_eq!(&boot_option_name(0x1a)[..], &"Boot001A".encode_utf16().collect::<Vec<_>>()[..]);
        let mut option = vec![1, 0, 0, 0, 4, 0];
        option.extend("gala".encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        option.extend([0x7f, 0xff, 4, 0]);
        let mut out = [0u16; 8];
        assert_eq!(load_option_description(&option, &mut out), Some(4));
        assert_eq!(Utf16Text(&out[..4]).to_string(), "gala");
        assert_eq!(load_option_description(&option[..10], &mut out), None);
        assert_eq!(Utf16Text(&BOOT_CURRENT).to_string(), "BootCurrent");
    }

    #[test]
    fn guids_read_as_the_registry_writes_them() {
        extern crate std;
        use std::string::ToString;
        assert_eq!(
            GuidText(&GLOBAL_VARIABLE).to_string(),
            "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"
        );
    }

    #[test]
    fn tables_are_read_by_their_signatures() {
        assert_eq!(
            parse_system_table(&system_table(0x7e00_0000)),
            Ok(((2 << 16) | 70, 0x7f00_0000, 0x7e00_0000))
        );
        let mut bad = system_table(0x7e00_0000);
        bad[0] ^= 1;
        assert!(parse_system_table(&bad).is_err());
        assert!(parse_system_table(&system_table(0)).is_err());
        assert_eq!(parse_runtime_table(&runtime_table([1, 2, 3])), Ok([1, 2, 3]));
        assert!(parse_runtime_table(&runtime_table([1, 0, 3])).is_err());
        let mut short = runtime_table([1, 2, 3]);
        short[12..16].copy_from_slice(&64u32.to_le_bytes());
        assert!(parse_runtime_table(&short).is_err());
    }

    #[test]
    fn only_runtime_regions_are_kept() {
        let mut map = [0u8; 48 * 4];
        map[0..48].copy_from_slice(&descriptor(7, 0x10_0000, 16, MEMORY_WB));
        map[48..96].copy_from_slice(&descriptor(
            RUNTIME_CODE,
            0x7e00_0000,
            8,
            MEMORY_WB | MEMORY_RUNTIME,
        ));
        map[96..144].copy_from_slice(&descriptor(
            RUNTIME_DATA,
            0x7e00_8000,
            4,
            MEMORY_WB | MEMORY_RUNTIME,
        ));
        map[144..192].copy_from_slice(&descriptor(
            MMIO,
            0xffc0_0000,
            1024,
            MEMORY_UC | MEMORY_RUNTIME,
        ));
        let mut out = [Region::default(); MAX_REGIONS];
        assert_eq!(runtime_regions(&map, 48, &mut out), Ok(3));
        assert_eq!(
            out[0],
            Region {
                kind: RUNTIME_CODE,
                phys: 0x7e00_0000,
                pages: 8,
                attribute: MEMORY_WB | MEMORY_RUNTIME
            }
        );
        assert!(!out[0].is_mmio() && !out[1].is_mmio() && out[2].is_mmio());
        // Services in the code region, and one outside it.
        let rt = runtime(
            1,
            2,
            &[u16::from(b'E'), u16::from(b'D'), 0],
            [0x7e00_0010, 0x7e00_0020, 0x7e00_0030],
            out,
            3,
        );
        let rt = rt.ok().map(|r| (r.vendor().len(), r.bytes()));
        assert_eq!(rt, Some((2, (8 + 4 + 1024) * 4096)));
        assert!(runtime(1, 2, &[], [0x7e00_8010, 0x7e00_0020, 0x7e00_0030], out, 3).is_err());
        // A misaligned region, descriptors too short, no runtime regions.
        let mut odd = [0u8; 48];
        odd.copy_from_slice(&descriptor(RUNTIME_DATA, 0x7e00_8010, 4, MEMORY_RUNTIME));
        assert!(runtime_regions(&odd, 48, &mut out).is_err());
        assert!(runtime_regions(&map, 32, &mut out).is_err());
        assert!(runtime_regions(&map[..48], 48, &mut out).is_err());
    }

    #[test]
    fn too_many_regions_are_counted_and_refused() {
        let mut map = [0u8; 48 * (MAX_REGIONS + 2)];
        for (i, d) in map.chunks_exact_mut(48).enumerate() {
            d.copy_from_slice(&descriptor(
                RUNTIME_DATA,
                0x1000 * (i as u64 + 1),
                1,
                MEMORY_RUNTIME,
            ));
        }
        let mut out = [Region::default(); MAX_REGIONS];
        assert_eq!(
            runtime_regions(&map, 48, &mut out),
            Err(Missing::TooManyRegions(MAX_REGIONS + 2))
        );
    }
}
