//! What the firmware says about the hardware (SMBIOS, DMTF DSP0134): the
//! kernel hands it to programs (GetSystemFirmwareTable's `RSMB`), which
//! read the machine's name and its installed memory there.

/// The version told: 3.0, the first with the 64-bit entry point.
const VERSION: [u8; 2] = [3, 0];

/// Where the tables are: the BIOS's own area below 1 MiB, which the memory
/// map has as reserved and mapped.
pub const AT: u64 = 0xf_0000;

/// A structure of `kind`, its formatted area after the header and its
/// strings.
fn structure(out: &mut Vec<u8>, kind: u8, handle: u16, area: &[u8], strings: &[&str]) {
    out.extend([kind, 4 + area.len() as u8]);
    out.extend(handle.to_le_bytes());
    out.extend(area);
    for s in strings {
        out.extend(s.as_bytes());
        out.push(0);
    }
    out.extend(if strings.is_empty() { &[0, 0][..] } else { &[0] });
}

/// The entry point and the structures after it, for `AT`, of a machine
/// with `memory` bytes.
pub fn build(memory: u64) -> Vec<u8> {
    const ARRAY: u16 = 0x1000;
    let mut t = Vec::new();
    // Type 0, the BIOS: vendor and version; characteristics: none told
    // (bit 3), and that this is a virtual machine (second extension byte,
    // bit 4); no embedded controller.
    let mut bios = vec![1, 2, 0, 0xf0, 0, 0];
    bios.extend(8u64.to_le_bytes());
    bios.extend([0, 1 << 4, VERSION[0], VERSION[1], 0xff, 0xff]);
    structure(&mut t, 0, 0, &bios, &["gala", env!("CARGO_PKG_VERSION")]);
    // Type 1, the system: maker, product, version; no serial number, no
    // UUID (zeros), woken by the power switch.
    let mut system = vec![1, 2, 3, 0];
    system.extend([0; 16]);
    system.extend([6, 0, 0]);
    structure(&mut t, 1, 0x100, &system, &["gala", "galavm", env!("CARGO_PKG_VERSION")]);
    // Type 16, the memory array: on the system board, system memory, no
    // error correction; its capacity in the extended field; one device.
    let mut array = vec![3, 3, 3];
    array.extend(0x8000_0000u32.to_le_bytes());
    array.extend([0xfe, 0xff, 1, 0]);
    array.extend(memory.to_le_bytes());
    structure(&mut t, 16, ARRAY, &array, &[]);
    // Type 17, the device: all of the memory, in MiB (more than fits the
    // old field: in the extended one). A DIMM, 64 bits wide, of an
    // unknown type and speed.
    let mib = (memory >> 20) as u32;
    let mut device = Vec::from(ARRAY.to_le_bytes());
    device.extend([0xfe, 0xff, 64, 0, 64, 0]);
    device.extend((mib.min(0x7fff) as u16).to_le_bytes());
    device.extend([9, 0, 1, 0, 2, 4, 0, 0, 0, 0, 0, 0, 0, 0]);
    device.extend((if mib < 0x7fff { 0 } else { mib }).to_le_bytes());
    device.extend([0; 8]);
    structure(&mut t, 17, 0x1100, &device, &["RAM"]);
    structure(&mut t, 127, 0x7f00, &[], &[]);

    // The entry point, on 16 bytes, and the table on the next.
    let mut entry = Vec::from(*b"_SM3_");
    entry.extend([0, 24, VERSION[0], VERSION[1], 0, 1, 0]);
    entry.extend((t.len() as u32).to_le_bytes());
    entry.extend((AT + 32).to_le_bytes());
    entry[5] = entry.iter().fold(0u8, |sum, b| sum.wrapping_sub(*b));
    entry.resize(32, 0);
    entry.extend(t);
    entry
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The structures' types and formatted areas (header included).
    fn read(mut t: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut all = Vec::new();
        while !t.is_empty() {
            let len = usize::from(t[1]);
            all.push((t[0], t[..len].to_vec()));
            let end = t[len..].windows(2).position(|w| w == [0, 0]).unwrap();
            t = &t[len + end + 2..];
        }
        all
    }

    #[test]
    fn the_entry_point_and_the_lengths_the_standard_gives() {
        let b = build(2 << 30);
        assert_eq!(b[..24].iter().fold(0u8, |a, b| a.wrapping_add(*b)), 0);
        assert_eq!(b[12..16], ((b.len() - 32) as u32).to_le_bytes());
        assert_eq!(b[16..24], (AT + 32).to_le_bytes());
        let all = read(&b[32..]);
        let lengths: Vec<_> = all.iter().map(|(kind, s)| (*kind, s.len())).collect();
        assert_eq!(lengths, [(0, 0x18), (1, 0x1b), (16, 0x17), (17, 0x28), (127, 4)]);
        assert_eq!(all[1].1[0x18], 6);
        assert_eq!(all[2].1[0x0f..0x17], (2u64 << 30).to_le_bytes());
    }

    #[test]
    fn all_of_the_memory_is_in_the_device() {
        for (gib, old, extended) in [(2u64, 2048u16, 0u32), (31, 31744, 0), (64, 0x7fff, 65536)] {
            let device = read(&build(gib << 30)[32..]).remove(3).1;
            assert_eq!(device[0x0c..0x0e], old.to_le_bytes());
            assert_eq!(device[0x1c..0x20], extended.to_le_bytes());
        }
    }
}
