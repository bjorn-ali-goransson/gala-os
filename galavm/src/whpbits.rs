//! The bit layouts the Windows backend (`whp.rs`) packs and unpacks,
//! apart from it so the host tests check them on any platform. From
//! Microsoft's Windows Hypervisor Platform documentation (the exit
//! context and virtual processor data types), whose C bitfields are laid
//! out from the least significant bit.

use crate::portio::Access;

/// `WHV_X64_IO_PORT_ACCESS_INFO`: IsWrite:1, AccessSize:3, StringOp:1,
/// RepPrefix:1. AccessSize is the access's width in bytes (1, 2 or 4: a
/// three-bit field holds 4).
pub fn io_access(info: u32, port: u16) -> Result<Access, String> {
    let size = ((info >> 1) & 7) as u8;
    if !matches!(size, 1 | 2 | 4) {
        return Err(format!(
            "port {port:#x}: an I/O exit with access size {size} (AccessInfo {info:#x})"
        ));
    }
    Ok(Access {
        port,
        size,
        write: info & 1 != 0,
        string: info & (1 << 4) != 0,
        rep: info & (1 << 5) != 0,
    })
}

/// `WHV_VP_EXIT_CONTEXT`'s byte after ExecutionState: InstructionLength:4
/// (the exiting instruction's length), Cr8:4.
pub fn instruction_length(bitfield: u8) -> u64 {
    u64::from(bitfield & 0xf)
}

/// `WHV_X64_SEGMENT_REGISTER`'s Attributes: SegmentType:4,
/// NonSystemSegment:1, DescriptorPrivilegeLevel:2, Present:1, Reserved:4,
/// Available:1, Long:1, Default:1, Granularity:1.
pub fn segment_attributes(
    kind: u8,
    system: bool,
    long: bool,
    default: bool,
    granular: bool,
) -> u16 {
    u16::from(kind & 0xf)
        | (u16::from(!system) << 4)
        | (1 << 7)
        | (u16::from(long) << 13)
        | (u16::from(default) << 14)
        | (u16::from(granular) << 15)
}

/// The 64-bit code segment the kernel is entered on (execute/read,
/// accessed, long mode).
pub fn code_segment() -> u16 {
    segment_attributes(11, false, true, false, true)
}

/// Its data segments (read/write, accessed, 32-bit default).
pub fn data_segment() -> u16 {
    segment_attributes(3, false, false, true, true)
}

/// A busy 64-bit TSS (type 11), and an LDT (type 2): what a long-mode
/// processor that has loaded neither yet holds.
pub fn tss_segment() -> u16 {
    segment_attributes(11, true, false, false, false)
}

pub fn ldt_segment() -> u16 {
    segment_attributes(2, true, false, false, false)
}

/// `WHV_CAPABILITY_FEATURES`: PartialUnmap:1, LocalApicEmulation:1, ...
pub fn local_apic_emulation(features: u64) -> bool {
    features & 2 != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_access_bits() {
        // `rep outsb` to 0xe9: write, 1 byte, string, REP.
        let a = io_access(1 | (1 << 1) | (1 << 4) | (1 << 5), 0xe9).unwrap();
        assert_eq!(a, Access { port: 0xe9, size: 1, write: true, string: true, rep: true });
        // `in eax, dx`: a 4-byte read.
        let a = io_access(4 << 1, 0xcfc).unwrap();
        assert_eq!(a, Access { port: 0xcfc, size: 4, write: false, string: false, rep: false });
        assert!(io_access(3 << 1, 0x80).unwrap_err().contains("access size 3"));
        assert_eq!(instruction_length(0xa2), 2);
    }

    /// The attributes are those of the descriptors the kernel's own GDT
    /// holds (Intel SDM's access byte, then the flags nibble shifted
    /// past the limit's top bits): 0x9b/0xa for the code, 0x93/0xc for
    /// the data.
    #[test]
    fn segment_attribute_words() {
        assert_eq!(code_segment(), 0xa09b);
        assert_eq!(data_segment(), 0xc093);
        assert_eq!(tss_segment(), 0x008b);
        assert_eq!(ldt_segment(), 0x0082);
        assert!(local_apic_emulation(0b10));
        assert!(!local_apic_emulation(0b01));
    }
}
