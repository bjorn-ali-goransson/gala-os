//! The IP discovery table: what an AMD GPU says it is made of. The card
//! keeps it at the top of its VRAM (the driver reads it through the
//! memory window, or from a file in a debugging setup); it lists each
//! die's hardware blocks (GC, SDMA, MMHUB, PSP's MP0, the SMU's MP1, ...)
//! with their version and register base addresses, which is how the
//! driver picks the code for each block instead of a table by PCI id.
//!
//! Ported from amdgpu's `discovery.h` (layouts, signatures, versions) and
//! the checks of `amdgpu_discovery.c` (Linux 6.18, AMD's MIT notice:
//! THIRD_PARTY.md); hardware ids from `soc15_hw_ip.h`. Every offset the
//! table gives is checked against its length here, which amdgpu trusts:
//! a table that is short or points outside itself is an `Error`, not a
//! read past the end.

/// `binary_header.binary_signature`.
pub const BINARY_SIGNATURE: u32 = 0x2821_1407;
/// `ip_discovery_header.signature` ("IPDS").
pub const DISCOVERY_TABLE_SIGNATURE: u32 = 0x5344_5049;
/// `gpu_info_header.table_id` of the GC table ("GC").
pub const GC_TABLE_ID: u32 = 0x4347;

/// The tables `binary_header.table_list` indexes.
pub const IP_DISCOVERY: usize = 0;
pub const GC: usize = 1;
pub const HARVEST_INFO: usize = 2;
pub const VCN_INFO: usize = 3;
pub const MALL_INFO: usize = 4;
pub const NPS_INFO: usize = 5;
pub const TOTAL_TABLES: usize = 6;

/// Hardware ids (`soc15_hw_ip.h`), the ones gala's driver names.
pub mod hw_id {
    pub const MP1: u16 = 1;
    pub const THM: u16 = 3;
    pub const SMUIO: u16 = 4;
    pub const CLKA: u16 = 6;
    pub const GC: u16 = 11;
    pub const VCN: u16 = 12;
    pub const DCI: u16 = 15;
    pub const VPE: u16 = 21;
    pub const MMHUB: u16 = 34;
    pub const ATHUB: u16 = 35;
    pub const OSSSYS: u16 = 40;
    pub const HDP: u16 = 41;
    pub const SDMA0: u16 = 42;
    pub const SDMA1: u16 = 43;
    pub const DF: u16 = 46;
    pub const SDMA2: u16 = 68;
    pub const SDMA3: u16 = 69;
    pub const PCIE: u16 = 70;
    pub const NBIF: u16 = 108;
    pub const UMC: u16 = 150;
    pub const MP0: u16 = 255;
    pub const DMU: u16 = 271;

    /// The block's name as amdgpu's `hw_id_names` spells it.
    pub fn name(id: u16) -> &'static str {
        match id {
            MP1 => "MP1",
            THM => "THM",
            SMUIO => "SMUIO",
            CLKA => "CLKA",
            GC => "GC",
            VCN => "VCN",
            DCI => "DCI",
            VPE => "VPE",
            MMHUB => "MMHUB",
            ATHUB => "ATHUB",
            OSSSYS => "OSSSYS",
            HDP => "HDP",
            SDMA0 => "SDMA0",
            SDMA1 => "SDMA1",
            DF => "DF",
            SDMA2 => "SDMA2",
            SDMA3 => "SDMA3",
            PCIE => "PCIE",
            NBIF => "NBIF",
            UMC => "UMC",
            MP0 => "MP0",
            DMU => "DMU",
            _ => "?",
        }
    }
}

/// Why a table was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Shorter than what it says it holds, or an offset past its end.
    Short,
    /// `binary_signature` is not BINARY_SIGNATURE.
    BinarySignature,
    /// The byte sum after `binary_checksum` is not it.
    BinaryChecksum,
    /// The IP table's signature is not DISCOVERY_TABLE_SIGNATURE.
    TableSignature,
    /// A table's byte sum is not its `table_info.checksum`.
    TableChecksum(usize),
    /// A die's header names another die than its place in the list.
    DieId { expected: u16, found: u16 },
    /// No IP discovery table (its offset is 0).
    NoIpTable,
    /// More dies than the header's list holds (16).
    Dies(u16),
}

/// The table's headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub version_major: u16,
    pub version_minor: u16,
    /// The IP table's version (1 to 4: which `ip` layout its entries
    /// have).
    pub ip_version: u16,
    pub dies: u16,
    /// Version 4: base addresses are 64-bit.
    pub base_64: bool,
    /// Each table's (offset, size) in the binary; (0, 0) when absent.
    pub tables: [(u16, u16); TOTAL_TABLES],
}

/// One hardware block instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ip {
    pub die: u16,
    pub hw_id: u16,
    pub instance: u8,
    pub major: u8,
    pub minor: u8,
    /// For VCN, bits 7:6 are the encode/decode harvest (amdgpu masks them
    /// off: `vcn_config`); kept here as the table has it.
    pub revision: u8,
    /// Version 1-2: the harvest nibble; version 3-4: the sub-revision.
    pub sub_revision: u8,
    /// Version 3-4: the variant nibble.
    pub variant: u8,
    /// Its register base addresses, the first `bases` of them.
    pub base: [u64; MAX_BASES],
    pub bases: u8,
}

/// The most base addresses gala keeps of one block (amdgpu keeps up to
/// IP_MAX_BASE... per block; RDNA blocks have at most a handful).
pub const MAX_BASES: usize = 8;

fn u16_at(b: &[u8], at: usize) -> Result<u16, Error> {
    let s = b.get(at..at + 2).ok_or(Error::Short)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, Error> {
    let s = b.get(at..at + 4).ok_or(Error::Short)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_at(b: &[u8], at: usize) -> Result<u64, Error> {
    Ok(u64::from(u32_at(b, at)?) | (u64::from(u32_at(b, at + 4)?) << 32))
}

/// amdgpu_discovery_calculate_checksum: the 16-bit sum of the bytes.
pub fn checksum(data: &[u8]) -> u16 {
    data.iter().fold(0u16, |s, &b| s.wrapping_add(u16::from(b)))
}

/// binary_header: signature (4), version major/minor (2+2), checksum (2),
/// size (2), then TOTAL_TABLES table_info of 8 bytes.
const BINARY_HEADER: usize = 12 + 8 * TOTAL_TABLES;
/// Where the binary checksum's sum starts: after `binary_checksum`.
const SUMMED_FROM: usize = 10;
/// ip_discovery_header: signature, version, size, id, num_dies, 16
/// die_info, a 2-byte union.
const DIE_INFO: usize = 14;
const MAX_DIES: u16 = 16;

/// Checks the binary and its IP table and calls `each` for every block
/// of every die, in the table's order; the headers when it is whole.
/// `bin` is the table as the card holds it (its first `binary_size`
/// bytes matter).
pub fn parse(bin: &[u8], mut each: impl FnMut(&Ip)) -> Result<Header, Error> {
    if u32_at(bin, 0)? != BINARY_SIGNATURE {
        return Err(Error::BinarySignature);
    }
    let size = usize::from(u16_at(bin, 10)?);
    let body = bin.get(SUMMED_FROM + 2..size).ok_or(Error::Short)?;
    // amdgpu sums from after binary_checksum to binary_size.
    if checksum(body) != u16_at(bin, 8)? {
        return Err(Error::BinaryChecksum);
    }
    let bin = &bin[..size];
    if size < BINARY_HEADER {
        return Err(Error::Short);
    }
    let mut tables = [(0u16, 0u16); TOTAL_TABLES];
    let mut sums = [0u16; TOTAL_TABLES];
    for (i, t) in tables.iter_mut().enumerate() {
        let at = 12 + 8 * i;
        *t = (u16_at(bin, at)?, u16_at(bin, at + 4)?);
        sums[i] = u16_at(bin, at + 2)?;
    }
    let ip_at = usize::from(tables[IP_DISCOVERY].0);
    if ip_at == 0 {
        return Err(Error::NoIpTable);
    }
    if u32_at(bin, ip_at)? != DISCOVERY_TABLE_SIGNATURE {
        return Err(Error::TableSignature);
    }
    let ip_version = u16_at(bin, ip_at + 4)?;
    let ip_size = usize::from(u16_at(bin, ip_at + 6)?);
    let ip_table = bin.get(ip_at..ip_at + ip_size).ok_or(Error::Short)?;
    if checksum(ip_table) != sums[IP_DISCOVERY] {
        return Err(Error::TableChecksum(IP_DISCOVERY));
    }
    // The other tables amdgpu checks the same way (by their own
    // header's size, here the table_info size): GC's.
    let (gc_at, gc_size) = (usize::from(tables[GC].0), usize::from(tables[GC].1));
    if gc_at != 0 {
        let gc = bin.get(gc_at..gc_at + gc_size).ok_or(Error::Short)?;
        if checksum(gc) != sums[GC] {
            return Err(Error::TableChecksum(GC));
        }
    }
    let dies = u16_at(bin, ip_at + 12)?;
    if dies > MAX_DIES {
        return Err(Error::Dies(dies));
    }
    let flags_at = ip_at + DIE_INFO + 4 * usize::from(MAX_DIES);
    let base_64 = ip_version == 4 && bin.get(flags_at).ok_or(Error::Short)? & 1 != 0;
    for die in 0..dies {
        let die_at = usize::from(u16_at(bin, ip_at + DIE_INFO + 4 * usize::from(die) + 2)?);
        let found = u16_at(bin, die_at)?;
        if found != die {
            return Err(Error::DieId { expected: die, found });
        }
        let ips = u16_at(bin, die_at + 2)?;
        let mut at = die_at + 4;
        for _ in 0..ips {
            let head = bin.get(at..at + 8).ok_or(Error::Short)?;
            let n = head[3];
            let mut ip = Ip {
                die,
                hw_id: u16::from_le_bytes([head[0], head[1]]),
                instance: head[2],
                major: head[4],
                minor: head[5],
                revision: head[6],
                sub_revision: head[7] & 0xf,
                variant: if ip_version >= 3 { head[7] >> 4 } else { 0 },
                base: [0; MAX_BASES],
                bases: n.min(MAX_BASES as u8),
            };
            let width = if base_64 { 8 } else { 4 };
            for k in 0..usize::from(n) {
                let a = at + 8 + width * k;
                let v = if base_64 { u64_at(bin, a)? } else { u64::from(u32_at(bin, a)?) };
                if let Some(slot) = ip.base.get_mut(k) {
                    *slot = v;
                }
            }
            each(&ip);
            at += 8 + width * usize::from(n);
        }
    }
    Ok(Header {
        version_major: u16_at(bin, 4)?,
        version_minor: u16_at(bin, 6)?,
        ip_version,
        dies,
        base_64,
        tables,
    })
}

/// The GC table's first fields, common to its versions 1.x and 2.x
/// (`gc_info_v1_0`, `gc_info_v2_0`): the shader engines, the wave size
/// and so on. The fields after `gc_num_rb_per_se` differ by version and
/// are not read here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcInfo {
    pub version_major: u16,
    pub version_minor: u16,
    pub num_se: u32,
    /// v1: WGPs per shader array (wgp0); v2: CUs per shader array.
    pub num_cu_or_wgp0: u32,
    /// v1: wgp1 per shader array; v2: shader arrays per SE.
    pub num_sh_or_wgp1: u32,
    pub num_rb_per_se: u32,
}

/// The GC table of a binary `parse` took.
pub fn gc_info(bin: &[u8], header: &Header) -> Result<Option<GcInfo>, Error> {
    let at = usize::from(header.tables[GC].0);
    if at == 0 {
        return Ok(None);
    }
    if u32_at(bin, at)? != GC_TABLE_ID {
        return Err(Error::TableSignature);
    }
    Ok(Some(GcInfo {
        version_major: u16_at(bin, at + 4)?,
        version_minor: u16_at(bin, at + 6)?,
        num_se: u32_at(bin, at + 12)?,
        num_cu_or_wgp0: u32_at(bin, at + 16)?,
        num_sh_or_wgp1: u32_at(bin, at + 20)?,
        num_rb_per_se: u32_at(bin, at + 24)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// A table as a card would hold it, made from discovery.h's layout:
    /// one die with GC 12.0.1 (two base addresses), SDMA0 7.0.1 and MP0
    /// 14.0.3, version `ipv` (4 with 64-bit bases), and a GC table.
    fn table(ipv: u16, base_64: bool) -> Vec<u8> {
        let mut b = alloc::vec![0u8; BINARY_HEADER];
        let ip_at = b.len();
        // ip_discovery_header
        b.extend_from_slice(&DISCOVERY_TABLE_SIGNATURE.to_le_bytes());
        b.extend_from_slice(&ipv.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes()); // size, below
        b.extend_from_slice(&0u32.to_le_bytes()); // id
        b.extend_from_slice(&1u16.to_le_bytes()); // num_dies
        let die_info_at = b.len();
        b.resize(b.len() + 4 * 16, 0);
        b.push(u8::from(base_64));
        b.push(0);
        let die_at = b.len() as u16;
        b[die_info_at + 2..die_info_at + 4].copy_from_slice(&die_at.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes()); // die_id
        b.extend_from_slice(&3u16.to_le_bytes()); // num_ips
        type Block<'a> = (u16, u8, [u8; 3], u8, &'a [u64]);
        let ips: [Block; 3] = [
            (hw_id::GC, 0, [12, 0, 1], 0x21, &[0x1260, 0xa000]),
            (hw_id::SDMA0, 0, [7, 0, 1], 0, &[0x1260]),
            (hw_id::MP0, 0, [14, 0, 3], 0, &[0x16000]),
        ];
        for (id, inst, v, nib, bases) in ips {
            b.extend_from_slice(&id.to_le_bytes());
            b.push(inst);
            b.push(bases.len() as u8);
            b.extend_from_slice(&v);
            b.push(nib);
            for &a in bases {
                if base_64 {
                    b.extend_from_slice(&(a | 0x1_0000_0000).to_le_bytes());
                } else {
                    b.extend_from_slice(&(a as u32).to_le_bytes());
                }
            }
        }
        let ip_size = (b.len() - ip_at) as u16;
        b[ip_at + 6..ip_at + 8].copy_from_slice(&ip_size.to_le_bytes());
        let gc_at = b.len();
        b.extend_from_slice(&GC_TABLE_ID.to_le_bytes());
        b.extend_from_slice(&2u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&28u32.to_le_bytes());
        for v in [4u32, 8, 2, 4] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        let gc_size = (b.len() - gc_at) as u16;
        // binary_header
        b[0..4].copy_from_slice(&BINARY_SIGNATURE.to_le_bytes());
        b[4..6].copy_from_slice(&1u16.to_le_bytes());
        b[6..8].copy_from_slice(&0u16.to_le_bytes());
        let size = b.len() as u16;
        b[10..12].copy_from_slice(&size.to_le_bytes());
        let ip_sum = checksum(&b[ip_at..ip_at + usize::from(ip_size)]);
        let gc_sum = checksum(&b[gc_at..]);
        for (i, (at, sum, len)) in
            [(ip_at as u16, ip_sum, ip_size), (gc_at as u16, gc_sum, gc_size)]
                .into_iter()
                .enumerate()
        {
            let t = 12 + 8 * i;
            b[t..t + 2].copy_from_slice(&at.to_le_bytes());
            b[t + 2..t + 4].copy_from_slice(&sum.to_le_bytes());
            b[t + 4..t + 6].copy_from_slice(&len.to_le_bytes());
        }
        let sum = checksum(&b[SUMMED_FROM + 2..]);
        b[8..10].copy_from_slice(&sum.to_le_bytes());
        b
    }

    #[test]
    fn a_table_is_read_block_by_block() {
        for (ipv, wide) in [(1, false), (3, false), (4, false), (4, true)] {
            let b = table(ipv, wide);
            let mut seen = Vec::new();
            let h = parse(&b, |ip| seen.push(*ip)).unwrap();
            assert_eq!((h.version_major, h.ip_version, h.dies, h.base_64), (1, ipv, 1, wide));
            assert_eq!(seen.len(), 3);
            let gc = seen[0];
            assert_eq!((gc.hw_id, gc.major, gc.minor, gc.revision), (hw_id::GC, 12, 0, 1));
            assert_eq!(hw_id::name(gc.hw_id), "GC");
            assert_eq!(gc.bases, 2);
            let high = if wide { 0x1_0000_0000 } else { 0 };
            assert_eq!(&gc.base[..2], &[0x1260 | high, 0xa000 | high]);
            assert_eq!(gc.sub_revision, 1);
            assert_eq!(gc.variant, if ipv >= 3 { 2 } else { 0 });
            assert_eq!((seen[1].hw_id, seen[1].major), (hw_id::SDMA0, 7));
            assert_eq!((seen[2].hw_id, seen[2].major, seen[2].revision), (hw_id::MP0, 14, 3));
            let gi = gc_info(&b, &h).unwrap().unwrap();
            assert_eq!((gi.version_major, gi.num_se, gi.num_rb_per_se), (2, 4, 4));
        }
    }

    #[test]
    fn a_bad_table_is_refused_not_overread() {
        let good = table(4, false);
        let mut b = good.clone();
        b[0] ^= 1;
        assert_eq!(parse(&b, |_| {}), Err(Error::BinarySignature));
        let mut b = good.clone();
        let last = b.len() - 1;
        b[last] ^= 1;
        assert_eq!(parse(&b, |_| {}), Err(Error::BinaryChecksum));
        // Cut short: every prefix is an error, never a panic.
        for n in 0..good.len() {
            assert!(parse(&good[..n], |_| {}).is_err(), "prefix {n}");
        }
        // A die offset past the end (checksums fixed up).
        let mut b = good.clone();
        let ip_at = BINARY_HEADER;
        b[ip_at + DIE_INFO + 2..ip_at + DIE_INFO + 4].copy_from_slice(&0xfff0u16.to_le_bytes());
        let ip_size = usize::from(u16::from_le_bytes([b[ip_at + 6], b[ip_at + 7]]));
        let s = checksum(&b[ip_at..ip_at + ip_size]);
        b[14..16].copy_from_slice(&s.to_le_bytes());
        let s = checksum(&b[SUMMED_FROM + 2..]);
        b[8..10].copy_from_slice(&s.to_le_bytes());
        assert_eq!(parse(&b, |_| {}), Err(Error::Short));
        // Every single-byte change in the body is caught by a checksum or
        // reads as a different, still bounded, table.
        for i in SUMMED_FROM + 2..good.len() {
            let mut b = good.clone();
            b[i] = b[i].wrapping_add(1);
            assert!(parse(&b, |_| {}).is_err(), "byte {i}");
        }
    }
}
