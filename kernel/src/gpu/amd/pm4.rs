//! PM4 type-3 packets: what the driver writes on a GFX or compute ring to
//! run a user's indirect buffer and signal its fence. Three packets, as
//! gfx_v12_0's ring functions emit them: INDIRECT_BUFFER (run an IB),
//! RELEASE_MEM (once the work before it is done and caches written back,
//! write the fence's sequence number and optionally interrupt), and
//! WRITE_DATA (write dwords to memory or a register).
//!
//! Ported from amdgpu's `nvd.h` (opcodes and fields) and gfx_v12_0.c's
//! `ring_emit_ib_gfx`, `ring_emit_ib_compute`, `ring_emit_fence`,
//! `ring_emit_fence_kiq` and `ring_emit_wreg`; the event number from
//! `soc24_enum.h` (Linux 6.18, AMD's MIT notice: THIRD_PARTY.md).
//! Builders return the dwords; none writes a ring.

pub const PACKET_TYPE3: u32 = 3;
pub const OP_WRITE_DATA: u32 = 0x37;
pub const OP_INDIRECT_BUFFER: u32 = 0x3f;
pub const OP_RELEASE_MEM: u32 = 0x49;

/// The header of a type-3 packet of `count + 1` body dwords.
pub const fn header(op: u32, count: u32) -> u32 {
    (PACKET_TYPE3 << 30) | ((op & 0xff) << 8) | ((count & 0x3fff) << 16)
}

/// A header's opcode (CP_PACKET3_GET_OPCODE) and body length.
pub const fn decode(h: u32) -> (u32, usize) {
    ((h >> 8) & 0xff, ((h >> 16) & 0x3fff) as usize + 1)
}

/// INDIRECT_BUFFER's control word: VALID (compute rings set it).
pub const INDIRECT_BUFFER_VALID: u32 = 1 << 23;

/// Why a packet was not built: an address or a length the CP cannot take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not aligned as the packet needs (an IB to 4 bytes, a 64-bit fence
    /// write to 8).
    Unaligned,
    /// An IB of no dwords or of more than the control word's 20 bits.
    Length,
    /// A VMID past the 4 bits the control word holds.
    Vmid,
}

/// Which ring the IB is for: a compute ring's control word has VALID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ring {
    Gfx,
    Compute,
}

/// Runs the IB of `dwords` dwords at GPU address `addr` with VM `vmid`.
pub fn indirect_buffer(ring: Ring, addr: u64, dwords: u32, vmid: u32) -> Result<[u32; 4], Error> {
    if addr & 3 != 0 {
        return Err(Error::Unaligned);
    }
    if dwords == 0 || dwords >= 1 << 20 {
        return Err(Error::Length);
    }
    if vmid > 15 {
        return Err(Error::Vmid);
    }
    let valid = if ring == Ring::Compute { INDIRECT_BUFFER_VALID } else { 0 };
    Ok([
        header(OP_INDIRECT_BUFFER, 2),
        addr as u32,
        (addr >> 32) as u32,
        valid | dwords | (vmid << 24),
    ])
}

// RELEASE_MEM's fields (nvd.h).
pub const fn event_type(x: u32) -> u32 {
    x
}
pub const fn event_index(x: u32) -> u32 {
    x << 8
}
pub const GCR_GL2_WB: u32 = 1 << 21;
pub const GCR_SEQ: u32 = 1 << 22;
pub const fn cache_policy(x: u32) -> u32 {
    x << 25
}
pub const fn data_sel(x: u32) -> u32 {
    x << 29
}
pub const fn int_sel(x: u32) -> u32 {
    x << 24
}
/// soc24_enum.h's VGT_EVENT_TYPE.
pub const CACHE_FLUSH_AND_INV_TS_EVENT: u32 = 0x14;

/// The fence at the end of a submission (gfx_v12_0_ring_emit_fence):
/// once the work before it is done and L2 written back, write `seq` (its
/// low 32 bits, or all 64) to `addr`, and interrupt when `interrupt`.
pub fn release_mem(addr: u64, seq: u64, write64: bool, interrupt: bool) -> Result<[u32; 8], Error> {
    if addr & if write64 { 7 } else { 3 } != 0 {
        return Err(Error::Unaligned);
    }
    Ok([
        header(OP_RELEASE_MEM, 6),
        GCR_SEQ
            | GCR_GL2_WB
            | cache_policy(3)
            | event_type(CACHE_FLUSH_AND_INV_TS_EVENT)
            | event_index(5),
        data_sel(if write64 { 2 } else { 1 }) | int_sel(if interrupt { 2 } else { 0 }),
        addr as u32,
        (addr >> 32) as u32,
        seq as u32,
        (seq >> 32) as u32,
        0,
    ])
}

// WRITE_DATA's fields (nvd.h).
pub const fn dst_sel(x: u32) -> u32 {
    x << 8
}
pub const WR_ONE_ADDR: u32 = 1 << 16;
pub const WR_CONFIRM: u32 = 1 << 20;
pub const fn engine_sel(x: u32) -> u32 {
    x << 30
}

/// Where WRITE_DATA writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dst {
    /// A register (DST_SEL 0): `addr` is its dword offset.
    Register,
    /// Memory (DST_SEL 5), through the VM: `addr` is a GPU address,
    /// 4-byte aligned.
    Memory,
}

/// One dword written by the ME (engine 0), confirmed (gfx_v12_0's KIQ
/// fence and wreg). The packet is header, control, address low, address
/// high, data.
pub fn write_data(dst: Dst, addr: u64, value: u32) -> Result<[u32; 5], Error> {
    let sel = match dst {
        Dst::Register => 0,
        Dst::Memory => {
            if addr & 3 != 0 {
                return Err(Error::Unaligned);
            }
            5
        }
    };
    Ok([
        header(OP_WRITE_DATA, 3),
        engine_sel(0) | dst_sel(sel) | WR_CONFIRM,
        addr as u32,
        (addr >> 32) as u32,
        value,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers() {
        // PACKET3(PACKET3_INDIRECT_BUFFER, 2), as amdgpu and RADV write it.
        assert_eq!(header(OP_INDIRECT_BUFFER, 2), 0xc002_3f00);
        assert_eq!(header(OP_RELEASE_MEM, 6), 0xc006_4900);
        assert_eq!(header(OP_WRITE_DATA, 3), 0xc003_3700);
        assert_eq!(decode(0xc006_4900), (OP_RELEASE_MEM, 7));
    }

    #[test]
    fn an_ib_on_each_ring() {
        let g = indirect_buffer(Ring::Gfx, 0x1_2345_6780, 64, 3).unwrap();
        assert_eq!(g, [0xc002_3f00, 0x2345_6780, 1, 64 | (3 << 24)]);
        let c = indirect_buffer(Ring::Compute, 0x40_0000, 4, 1).unwrap();
        assert_eq!(c[3], INDIRECT_BUFFER_VALID | 4 | (1 << 24));
        assert_eq!(indirect_buffer(Ring::Gfx, 0x40_0002, 4, 1), Err(Error::Unaligned));
        assert_eq!(indirect_buffer(Ring::Gfx, 0x40_0000, 0, 1), Err(Error::Length));
        assert_eq!(indirect_buffer(Ring::Gfx, 0x40_0000, 1 << 20, 1), Err(Error::Length));
        assert_eq!(indirect_buffer(Ring::Gfx, 0x40_0000, 4, 16), Err(Error::Vmid));
    }

    #[test]
    fn a_fence() {
        let p = release_mem(0x8000_1000, 0x1_0000_0007, true, true).unwrap();
        assert_eq!(p[0], 0xc006_4900);
        // GCR_SEQ | GCR_GL2_WB | CACHE_POLICY(3) | EVENT_INDEX(5) | 0x14.
        assert_eq!(p[1], (1 << 22) | (1 << 21) | (3 << 25) | (5 << 8) | 0x14);
        assert_eq!(p[2], (2 << 29) | (2 << 24));
        assert_eq!(&p[3..], &[0x8000_1000, 0, 7, 1, 0]);
        let q = release_mem(0x8000_1004, 9, false, false).unwrap();
        assert_eq!(q[2], 1 << 29);
        assert_eq!(release_mem(0x8000_1004, 9, true, false), Err(Error::Unaligned));
        assert_eq!(release_mem(0x8000_1002, 9, false, false), Err(Error::Unaligned));
    }

    #[test]
    fn a_dword_written() {
        let m = write_data(Dst::Memory, 0x2_0000_0010, 0xdead_beef).unwrap();
        assert_eq!(m, [0xc003_3700, (5 << 8) | (1 << 20), 0x10, 2, 0xdead_beef]);
        let r = write_data(Dst::Register, 0x1234, 1).unwrap();
        assert_eq!(r[1], 1 << 20);
        assert_eq!(write_data(Dst::Memory, 0x11, 0), Err(Error::Unaligned));
        // Each packet's length is what its header says.
        assert_eq!(decode(m[0]).1, m.len() - 1);
        assert_eq!(decode(release_mem(0, 0, true, false).unwrap()[0]).1, 7);
        assert_eq!(decode(indirect_buffer(Ring::Gfx, 0, 1, 0).unwrap()[0]).1, 3);
    }
}
